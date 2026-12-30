package refresh

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/binary"
	"encoding/pem"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Status is a copy of a single reader's evidence. It contains no input bytes.
type Status struct {
	Revision, Origin    string
	Applied, Checked    time.Time
	Success             bool
	Reloads, Rejections uint64
}

// Tracker is updated by the serialized loader. The lock only protects publication
// and copies of the evidence. No disk or network operation runs under it.
type Tracker struct {
	mu          sync.Mutex
	state       Status
	lastVersion string
	failed      [32]byte
}

func (t *Tracker) Snapshot() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.state
}

const Unavailable = "unavailable"

var versionID = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$`)

func SafeVersion(id string) string {
	if !versionID.MatchString(id) {
		return Unavailable
	}
	return id
}

// PublishVersion is only called on changed, accepted YAML. Reusing a release
// identifier makes it ambiguous until the next distinct release.
func (t *Tracker) PublishVersion(id string, store func()) {
	id = SafeVersion(id)
	if id == t.lastVersion {
		id = Unavailable
	} else {
		t.lastVersion = id
	}
	t.Publish(id, store)
}

// Publish commits a validated change. store must only swap the active pointer.
func (t *Tracker) Publish(revision string, store func()) {
	t.mu.Lock()
	defer t.mu.Unlock()
	store()
	s := &t.state
	if s.Origin == "" {
		s.Origin = "startup"
	} else {
		s.Origin = "reload"
		s.Reloads++
	}
	s.Revision = revision
	s.Applied = time.Now()
	s.Checked, s.Success = s.Applied, true
	t.failed = [32]byte{}
}

// Checked completes an attempt without an activation. Pass the bytes actually
// read for file failures (nil for unreadable files), no arguments for a fetch.
// Failure fingerprints are private and never included in Status or events.
func (t *Tracker) Checked(err error, files ...[]byte) {
	var fingerprint [32]byte
	if err != nil && len(files) > 0 {
		h := sha256.New()
		for _, b := range files {
			n := int64(len(b))
			if b == nil {
				n = -1
			}
			_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(n)))
			_, _ = h.Write(b)
		}
		h.Sum(fingerprint[:0])
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := &t.state
	if err != nil && (len(files) == 0 || s.Success || fingerprint != t.failed) {
		s.Rejections++
	}
	t.failed = fingerprint
	s.Checked, s.Success = time.Now(), err == nil
}

func frame(buf []byte, data []byte) []byte {
	return append(binary.BigEndian.AppendUint32(buf, uint32(len(data))), data...)
}

func publicID(buf []byte) string {
	sum := sha256.Sum256(buf)
	return "p-" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:]))
}

// TLSRevision is computed only from the validated public chain and trust roots.
func TLSRevision(chain [][]byte, roots []*pem.Block) string {
	buf := frame(nil, []byte("tls"))
	for _, der := range chain {
		buf = frame(frame(buf, []byte("cert")), der)
	}
	ordered := make([][]byte, len(roots))
	for i, root := range roots {
		ordered[i] = root.Bytes
	}
	slices.SortFunc(ordered, bytes.Compare)
	for _, der := range slices.CompactFunc(ordered, bytes.Equal) {
		buf = frame(frame(buf, []byte("ca")), der)
	}
	return publicID(buf)
}

type PublicKey struct {
	ID, Algorithm string
	Key           crypto.PublicKey
}

// KeysRevision identifies the accepted verification set, including algorithm
// pins, independent of source format, JSON property order or list order.
func KeysRevision(keys []PublicKey) string {
	records := make([][]byte, 0, len(keys))
	for _, k := range keys {
		der, err := x509.MarshalPKIXPublicKey(k.Key)
		if err != nil {
			return Unavailable
		}
		record := frame(frame(nil, []byte(k.ID)), []byte(k.Algorithm))
		records = append(records, frame(record, der))
	}
	slices.SortFunc(records, bytes.Compare)
	buf := frame(nil, []byte("jwtkeys"))
	for _, record := range records {
		buf = frame(buf, record)
	}
	return publicID(buf)
}

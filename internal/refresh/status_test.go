package refresh

import (
	"crypto/ed25519"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

type vectors struct {
	Chain, Roots [][]byte
	TLS, JWTKeys string
	Keys         []struct {
		ID  string
		Key ed25519.PublicKey
	}
	Steps []struct {
		Op, Input, Revision string
		OK                  bool
		Reloads, Rejected   uint64
	}
}

func fixture(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile("../../testdata/reload.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestReaderTransitions(t *testing.T) {
	var state Tracker
	err := errors.New("invalid")
	for i, step := range fixture(t).Steps {
		before := state.Snapshot()
		switch step.Op {
		case "apply":
			state.PublishVersion(step.Input, func() {})
		case "reject":
			state.Checked(err, []byte(step.Input))
		case "check":
			state.Checked(nil)
		default:
			t.Fatal(step.Op)
		}
		got := state.Snapshot()
		origin := "startup"
		if step.Reloads > 0 {
			origin = "reload"
		}
		if got.Origin != origin || got.Revision != step.Revision || got.Success != step.OK ||
			got.Reloads != step.Reloads || got.Rejections != step.Rejected || got.Checked.Before(before.Checked) ||
			(step.Op != "apply" && got.Applied != before.Applied) || (step.Op == "apply" && got.Applied != got.Checked) || got.Applied.IsZero() {
			t.Fatalf("step %d: %+v", i, got)
		}
	}
	before := state.Snapshot()
	state.Checked(err)
	state.Checked(err)
	if state.Snapshot().Rejections != before.Rejections+2 {
		t.Fatal("coalesced separate remote failures")
	}
}

func TestPublicRevisions(t *testing.T) {
	v := fixture(t)
	var roots []*pem.Block
	for _, b := range v.Roots {
		roots = append(roots, &pem.Block{Bytes: b})
	}
	if TLSRevision(v.Chain, roots) != v.TLS || TLSRevision(v.Chain, roots[1:]) != v.TLS ||
		TLSRevision(v.Chain, roots[:1]) == v.TLS || TLSRevision(v.Chain[:1], roots) == v.TLS {
		t.Fatal("chain or root identity")
	}
	slices.Reverse(v.Chain)
	if TLSRevision(v.Chain, roots) == v.TLS {
		t.Fatal("chain order")
	}
	var keys []PublicKey
	for _, k := range v.Keys {
		keys = append(keys, PublicKey{k.ID, "EdDSA", k.Key})
	}
	if KeysRevision(keys) != v.JWTKeys || KeysRevision(keys[:1]) == v.JWTKeys {
		t.Fatal("key overlap")
	}
	slices.Reverse(keys)
	if KeysRevision(keys) != v.JWTKeys {
		t.Fatal("key order")
	}
	keys[0].ID += "x"
	if KeysRevision(keys) == v.JWTKeys {
		t.Fatal("key identifier")
	}
	keys[0].ID = v.Keys[1].ID
	keys[0].Algorithm = "RS256"
	if KeysRevision(keys) == v.JWTKeys {
		t.Fatal("key algorithm")
	}
	for _, id := range []string{"", "_xyz", "x.", "x/y", "a\n", "中文", strings.Repeat("a", 64)} {
		if SafeVersion(id) != Unavailable {
			t.Fatal("unsafe revision")
		}
	}
	for _, id := range []string{"a", "1.2_ab-C", v.TLS, v.JWTKeys, strings.Repeat("x", 63)} {
		if SafeVersion(id) != id {
			t.Fatal("masked a valid id")
		}
	}
}

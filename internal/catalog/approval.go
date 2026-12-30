package catalog

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode"

	"example.com/mcp-gateway/internal/routes"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"
)

const (
	GroupsKey        = "com.example/toolGroups"
	ResourceParamKey = "com.example/resourceParam"
	AuthModesKey     = "com.example/authModes"
)

// Publication is a declaration by a service, never a grant. The normalized
// values are included in the operator's review even for private operations.
type Publication struct {
	Expose        bool     `json:"expose"`
	ResourceParam string   `json:"resourceParam,omitempty"`
	Groups        []string `json:"toolGroups,omitempty"`
	Modes         []string `json:"authModes"`
}

func (p Publication) normalizedCopy() (Publication, error) {
	p.Modes = slices.Clone(p.Modes)
	p.Groups = slices.Clone(p.Groups)
	err := p.normalize()
	return p, err
}

func (p *Publication) normalize() error {
	if p.Modes == nil {
		p.Modes = []string{"user"}
	}
	slices.Sort(p.Modes)
	if len(p.Modes) == 0 {
		return errors.New("empty auth modes")
	}
	for i, m := range p.Modes {
		if m != "user" && m != "workload" || i > 0 && p.Modes[i-1] == m {
			return errors.New("invalid auth modes")
		}
	}
	if p.Expose && !slices.Contains(p.Modes, "user") {
		return errors.New("workload-only publication")
	}
	slices.Sort(p.Groups)
	for i, g := range p.Groups {
		if !routes.ValidGroupName(g) || i > 0 && p.Groups[i-1] == g {
			return errors.New("invalid tool groups")
		}
	}
	if strings.ContainsAny(p.ResourceParam, "* /{}") || strings.IndexFunc(p.ResourceParam, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return errors.New("invalid resource parameter")
	}
	return nil
}

func restPublication(expose, param, modes yaml.Node) (Publication, error) {
	var p Publication
	if expose.Kind != 0 && (expose.ShortTag() != "!!bool" || expose.Decode(&p.Expose) != nil) {
		return p, errors.New("invalid x-gateway-expose")
	}
	if param.Kind != 0 && (param.ShortTag() != "!!str" || param.Decode(&p.ResourceParam) != nil || p.ResourceParam == "") {
		return p, errors.New("invalid x-resource-param")
	}
	if modes.Kind != 0 && (modes.Kind != yaml.SequenceNode || modes.Decode(&p.Modes) != nil || len(p.Modes) != len(modes.Content)) {
		return p, errors.New("invalid x-auth-modes")
	}
	err := p.normalize()
	return p, err
}

func toolPublication(tool *mcp.Tool) (Publication, error) {
	var p Publication
	for key, dst := range map[string]*[]string{GroupsKey: &p.Groups, AuthModesKey: &p.Modes} {
		if raw, ok := tool.Meta[key]; ok {
			// Decode into fresh arrays so sorting never mutates tools/list metadata.
			data, err := json.Marshal(raw)
			if err != nil || json.Unmarshal(data, dst) != nil || *dst == nil {
				return p, errors.New("expected metadata string array")
			}
		}
	}
	p.Expose = len(p.Groups) > 0
	if value, ok := tool.Meta[ResourceParamKey]; ok {
		p.ResourceParam, _ = value.(string)
		if p.ResourceParam == "" {
			return p, errors.New("empty resource parameter")
		}
		if schema, ok := tool.InputSchema.(map[string]any); ok && schema["additionalProperties"] == false {
			props, _ := schema["properties"].(map[string]any)
			if _, exists := props[p.ResourceParam]; !exists {
				return p, errors.New("unknown resource parameter")
			}
		}
	}
	err := p.normalize()
	return p, err
}

// Contract is the versioned review payload. SHA-256 covers exactly its compact
// JSON encoding. Service names prevent reusing an approval for another target.
type Contract struct {
	Version      int                 `json:"version"`
	Service      string              `json:"service"`
	Operations   []ContractOperation `json:"operations"`
	Instructions string              `json:"instructions,omitempty"`
	Resources    []*mcp.Resource     `json:"resources,omitempty"`
}

type ContractOperation struct {
	Name       string      `json:"operation"`
	ID         string      `json:"id"`
	Permission string      `json:"permission"`
	Retry      RetryPolicy `json:"retry"`
	Publication
	Tool *mcp.Tool `json:"tool,omitempty"`
}

type Review struct {
	Contract       Contract `json:"contract"`
	ApprovedDigest string   `json:"approvedDigest"`
}

// ReviewService accepts only complete discoveries. Metadata errors must not
// be silently converted to a digest over just the remaining operations.
func ReviewService(name string, sc ServiceCatalog) (Review, error) {
	if name == "" || len(sc.Operations) == 0 {
		return Review{}, errors.New("empty service contract")
	}
	c := Contract{Version: 1, Service: name, Instructions: sc.Instructions, Resources: slices.Clone(sc.Resources)}
	slices.SortFunc(c.Resources, func(a, b *mcp.Resource) int { return cmp.Compare(a.URI, b.URI) })
	for _, key := range slices.Sorted(maps.Keys(sc.Operations)) {
		op := sc.Operations[key]
		item := ContractOperation{Name: key, ID: op.ID, Permission: op.Permission, Retry: op.Retry, Publication: op.Publication}
		if item.Modes == nil {
			item.Modes = []string{"user"}
		}
		if op.Tool != nil {
			tool := *op.Tool
			tool.Meta = maps.Clone(tool.Meta)
			// These properties are already represented by the normalized fields.
			// Preserve all other tool metadata and the complete schemas.
			for _, k := range []string{GroupsKey, ResourceParamKey, AuthModesKey, MetaKey, RetryKey} {
				delete(tool.Meta, k)
			}
			item.Tool = &tool
		}
		c.Operations = append(c.Operations, item)
	}
	data, err := json.Marshal(c)
	if err != nil {
		return Review{}, err
	}
	hash := sha256.Sum256(data)
	return Review{Contract: c, ApprovedDigest: "sha256:" + hex.EncodeToString(hash[:])}, nil
}

// ReviewCandidates validates the selected services together, including route
// collisions. Candidate digests exist only in this private copy of the targets.
func ReviewCandidates(services map[string]routes.Service, selected map[string]ServiceCatalog, settings map[string]routes.ToolGroupSettings) ([]Review, error) {
	candidates := make(map[string]routes.Service, len(selected))
	reviews := make([]Review, 0, len(selected))
	for _, name := range slices.Sorted(maps.Keys(selected)) {
		svc, ok := services[name]
		if !ok {
			return nil, errors.New("unknown review target")
		}
		review, err := ReviewService(name, selected[name])
		if err != nil {
			return nil, errors.New("invalid contract for " + name)
		}
		svc.ApprovedDigest = review.ApprovedDigest
		candidates[name] = svc
		reviews = append(reviews, review)
	}
	if err := routes.ValidateCandidates(candidates, bindings(selected), settings); err != nil {
		return nil, err
	}
	return reviews, nil
}

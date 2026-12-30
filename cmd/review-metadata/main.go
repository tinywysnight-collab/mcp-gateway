// Command review-metadata prints the contract for operator review. It never
// executes a tool or REST business method, edits settings or issues a token.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"time"

	"example.com/mcp-gateway/internal/catalog"
	"example.com/mcp-gateway/internal/config"
	"example.com/mcp-gateway/internal/mtls"
)

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("review-metadata", flag.ContinueOnError)
	file := flags.String("config", "gateway.yaml", "Gateway settings for metadata-based discovery")
	mode := flags.String("auth-mode", "", "local or entra")
	service := flags.String("service", "", "review just this target (default all)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	cfg, err := config.GatewayArgs([]string{"--config=" + *file, "--auth-mode=" + *mode})
	if err != nil {
		return fmt.Errorf("invalid Gateway settings (%s)", config.Component(err))
	}
	if cfg.Routes != "" {
		return errors.New("provide settings with target protocols and no routes file")
	}
	subjects := cfg.DiscoveryServices()
	names := slices.Sorted(maps.Keys(subjects))
	if *service != "" {
		if _, ok := subjects[*service]; !ok {
			return errors.New("unknown target")
		}
		names = []string{*service}
	}
	tls, err := mtls.New(mtls.Files{Certificate: cfg.TLS.Cert, PrivateKey: cfg.TLS.Key, TrustBundle: cfg.TLS.CA}, cfg.TLS.DNS, cfg.TLS.CompanyDNS)
	if err != nil {
		return errors.New("invalid Gateway mTLS credentials")
	}
	selected := make(map[string]catalog.ServiceCatalog, len(names))
	for _, name := range names {
		svc := subjects[name]
		client := &http.Client{
			Transport: tls.TransportFor(svc.Address, cfg.Targets[name].ServerName),
			Timeout:   5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
		bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
		sc, q, _, err := catalog.ReadServiceRuntime(bounded, client, catalog.Endpoint{Address: svc.Address, OpenAPI: svc.OpenAPI, MCP: svc.MCP}, svc.Anonymous, nil)
		cancel()
		client.CloseIdleConnections()
		if err != nil || len(q) != 0 {
			return fmt.Errorf("target %s: discovery failed or metadata incomplete, no approval generated", name)
		}
		selected[name] = sc
	}
	reviews, err := catalog.ReviewCandidates(subjects, selected, cfg.ToolGroupSettings)
	if err != nil {
		return fmt.Errorf("invalid publication, no approval generated: %w", err)
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(reviews)
}

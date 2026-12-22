package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"vuln-checker-mcp/internal/aggregator"
	"vuln-checker-mcp/internal/mcpserver"
)

func main() {
	var (
		transport = flag.String("transport", "stdio", "MCP transport: stdio or http")
		addr      = flag.String("addr", ":8080", "Listen address for Streamable HTTP transport")
		timeout   = flag.Duration("timeout", 30*time.Second, "Upstream HTTP request timeout")
	)
	flag.Parse()

	// Always write logs to stderr so stdout stays strictly clean for stdio MCP JSON-RPC.
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	agg := aggregator.New(*timeout, os.Getenv("NVD_API_KEY"), os.Getenv("GITHUB_TOKEN"))
	server := mcpserver.New(agg)

	switch strings.ToLower(strings.TrimSpace(*transport)) {
	case "stdio":
		logger.Info("starting vuln-checker-mcp", "transport", "stdio", "version", mcpserver.ServerVersion)
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil {
			logger.Error("mcp stdio server exited with error", "error", err)
			os.Exit(1)
		}
	case "http":
		mux := http.NewServeMux()
		mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintln(w, "ok")
		})
		handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
			return server
		}, &mcp.StreamableHTTPOptions{
			Stateless: true,
		})
		mux.Handle("/mcp", handler)

		httpSrv := &http.Server{
			Addr:              *addr,
			Handler:           mux,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()

		logger.Info("starting vuln-checker-mcp", "transport", "http", "addr", *addr, "endpoint", "/mcp", "version", mcpserver.ServerVersion)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("mcp http server exited with error", "error", err)
			os.Exit(1)
		}
	default:
		logger.Error("unsupported transport", "transport", *transport, "expected", "stdio|http")
		os.Exit(2)
	}
}

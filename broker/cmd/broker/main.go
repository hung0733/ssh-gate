package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"ssh-gate/broker/internal/api"
	"ssh-gate/broker/internal/config"
	"ssh-gate/broker/internal/notify"
	"ssh-gate/broker/internal/store"
)

func main() {
	cfg, err := config.LoadFromEnv()
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	st, err := store.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("store initialization error: %v", err)
	}

	notifier := notify.NewFromConfig(cfg, st)
	srv := api.NewServer(cfg, st, notifier)

	stopJanitor := make(chan struct{})
	go st.StartJanitor(stopJanitor, srv.BroadcastExpired)

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var adminServer *http.Server
	if cfg.AdminListenAddr != "" {
		adminServer = &http.Server{
			Addr:              cfg.AdminListenAddr,
			Handler:           srv.AdminHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		log.Printf("sshgate-broker listening on %s (notify=%s)", cfg.ListenAddr, cfg.NotifyType)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server failed: %v", err)
		}
	}()

	if adminServer != nil {
		go func() {
			log.Printf("sshgate-broker internal admin UI listening on %s", cfg.AdminListenAddr)
			if err := adminServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("admin http server failed: %v", err)
			}
		}()
	}

	<-ctx.Done()
	log.Println("shutting down sshgate-broker...")
	close(stopJanitor)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(shutdownCtx); err != nil {
		log.Printf("http shutdown error: %v", err)
	}
	if adminServer != nil {
		if err := adminServer.Shutdown(shutdownCtx); err != nil {
			log.Printf("admin http shutdown error: %v", err)
		}
	}
}

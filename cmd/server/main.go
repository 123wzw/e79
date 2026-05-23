package main

import (
	"db-security-gateway/internal/api"
	"db-security-gateway/internal/config"
	"db-security-gateway/internal/crypto"
	"db-security-gateway/internal/masking"
	"db-security-gateway/internal/proxy"
	"os"
	"os/signal"
	"syscall"

	log "github.com/sirupsen/logrus"
)

func main() {
	log.SetLevel(log.InfoLevel)
	log.SetFormatter(&log.JSONFormatter{})

	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	keyManager := crypto.NewKeyManager()
	if err := keyManager.Init(); err != nil {
		log.Fatalf("Failed to init key manager: %v", err)
	}

	maskingEngine := masking.NewEngine()
	maskingEngine.LoadDefaultRules()

	dbProxy := proxy.NewProxyOptimized(cfg, keyManager)

	apiServer := api.NewServerV2(cfg, dbProxy, keyManager, maskingEngine)

	go func() {
		if err := apiServer.Start(); err != nil {
			log.Fatalf("API server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Info("Shutting down...")
	dbProxy.Stop()
	apiServer.Stop()
}

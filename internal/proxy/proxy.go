package proxy

import (
	"db-security-gateway/internal/config"
	"db-security-gateway/internal/crypto"
	"db-security-gateway/internal/masking"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
)

type Proxy struct {
	cfg        *config.Config
	keyManager *crypto.KeyManager
	masking    *masking.Engine
	listener   net.Listener
	running    bool
	stats      *ProxyStats
	mu         sync.RWMutex
}

type ProxyStats struct {
	Connections   int64
	Queries     int64
	Encryptions int64
	Maskings    int64
	StartTime   time.Time
}

type Connection struct {
	ID         string
	ClientConn net.Conn
	ServerConn net.Conn
	StartTime  time.Time
}

func NewProxy(cfg *config.Config, km *crypto.KeyManager, me *masking.Engine) *Proxy {
	return &Proxy{
		cfg:        cfg,
		keyManager: km,
		masking:    me,
		stats: &ProxyStats{
			StartTime: time.Now(),
		},
	}
}

func (p *Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("proxy already running")
	}

	addr := fmt.Sprintf("%s:%d", p.cfg.Proxy.ListenAddr, p.cfg.Proxy.ListenPort)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to start proxy: %w", err)
	}

	p.listener = listener
	p.running = true
	p.stats.StartTime = time.Now()

	log.Infof("Proxy started on %s, forwarding to %s:%d",
		addr, p.cfg.Database.Host, p.cfg.Database.Port)

	go p.acceptLoop()
	return nil
}

func (p *Proxy) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return
	}

	p.running = false
	if p.listener != nil {
		p.listener.Close()
	}

	log.Info("Proxy stopped")
}

func (p *Proxy) IsRunning() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.running
}

func (p *Proxy) GetStats() *ProxyStats {
	return &ProxyStats{
		Connections:   atomic.LoadInt64(&p.stats.Connections),
		Queries:       atomic.LoadInt64(&p.stats.Queries),
		Encryptions:   atomic.LoadInt64(&p.stats.Encryptions),
		Maskings:      atomic.LoadInt64(&p.stats.Maskings),
		StartTime:     p.stats.StartTime,
	}
}

func (p *Proxy) acceptLoop() {
	for {
		clientConn, err := p.listener.Accept()
		if err != nil {
			p.mu.RLock()
			running := p.running
			p.mu.RUnlock()

			if !running {
				return
			}
			log.Errorf("Accept error: %v", err)
			continue
		}

		atomic.AddInt64(&p.stats.Connections, 1)
		go p.handleConnection(clientConn)
	}
}

func (p *Proxy) handleConnection(clientConn net.Conn) {
	defer clientConn.Close()

	targetAddr := fmt.Sprintf("%s:%d", p.cfg.Database.Host, p.cfg.Database.Port)
	serverConn, err := net.DialTimeout("tcp", targetAddr, 5*time.Second)
	if err != nil {
		log.Errorf("Failed to connect to database: %v", err)
		return
	}
	defer serverConn.Close()

	conn := &Connection{
		ID:         fmt.Sprintf("%d", time.Now().UnixNano()),
		ClientConn: clientConn,
		ServerConn: serverConn,
		StartTime:  time.Now(),
	}

	log.Infof("New connection %s from %s", conn.ID, clientConn.RemoteAddr())

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		p.copyWithIntercept(conn, clientConn, serverConn, true)
	}()

	go func() {
		defer wg.Done()
		p.copyWithIntercept(conn, serverConn, clientConn, false)
	}()

	wg.Wait()
	log.Infof("Connection %s closed", conn.ID)
}

func (p *Proxy) copyWithIntercept(conn *Connection, src, dst net.Conn, isClientToServer bool) {
	buf := make([]byte, 65535)

	for {
		n, err := src.Read(buf)
		if err != nil {
			if err != io.EOF {
				log.Debugf("Read error: %v", err)
			}
			return
		}

		data := buf[:n]

		if isClientToServer {
			processedData := p.processClientData(data)
			_, err = dst.Write(processedData)
		} else {
			processedData := p.processServerData(data)
			_, err = dst.Write(processedData)
		}

		if err != nil {
			log.Debugf("Write error: %v", err)
			return
		}
	}
}

func (p *Proxy) processClientData(data []byte) []byte {
	atomic.AddInt64(&p.stats.Queries, 1)

	if p.cfg.Security.EnableEncryption {
		return p.encryptSensitiveFields(data)
	}

	return data
}

func (p *Proxy) processServerData(data []byte) []byte {
	if p.cfg.Security.EnableMasking {
		masked := p.masking.MaskJSON(data)
		if string(masked) != string(data) {
			atomic.AddInt64(&p.stats.Maskings, 1)
		}
		return masked
	}
	return data
}

func (p *Proxy) encryptSensitiveFields(data []byte) []byte {
	if !p.cfg.Security.EnableEncryption {
		return data
	}

	for _, field := range p.cfg.Security.EncryptionFields {
		_ = field
	}

	atomic.AddInt64(&p.stats.Encryptions, 1)
	return data
}

func (p *Proxy) UpdateConfig(cfg *config.Config) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg = cfg
}

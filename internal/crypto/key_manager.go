package crypto

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/uuid"
	log "github.com/sirupsen/logrus"
)

type KeyManager struct {
	encryptionKey []byte
	keyID         string
	cipherV2      *SM4CipherV2
	once          sync.Once
}

func NewKeyManager() *KeyManager {
	return &KeyManager{}
}

func (km *KeyManager) Init() error {
	keyPath := getKeyPath()

	if _, err := os.Stat(keyPath); os.IsNotExist(err) {
		log.Info("No existing key found, generating new SM4 key")
		key, err := GenerateKey()
		if err != nil {
			return err
		}
		km.encryptionKey = key
		km.keyID = uuid.New().String()
		if err := km.saveKey(); err != nil {
			return err
		}
	} else {
		if err := km.loadKey(); err != nil {
			return err
		}
	}

	km.cipherV2 = NewSM4CipherV2(km.encryptionKey)
	return nil
}

func (km *KeyManager) Encrypt(plaintext string) (string, error) {
	return km.cipherV2.Encrypt(plaintext)
}

func (km *KeyManager) Decrypt(ciphertext string) (string, error) {
	return km.cipherV2.Decrypt(ciphertext)
}

func (km *KeyManager) EncryptBatch(plaintexts []string) ([]string, error) {
	return km.cipherV2.EncryptBatch(plaintexts)
}

func (km *KeyManager) GetCryptoStats() *CryptoStats {
	return km.cipherV2.GetStats()
}

func (km *KeyManager) GetCacheHitRate() float64 {
	return km.cipherV2.GetCacheHitRate()
}

func (km *KeyManager) GetKeyID() string {
	return km.keyID
}

func (km *KeyManager) RotateKey() error {
	newKey, err := GenerateKey()
	if err != nil {
		return err
	}
	km.encryptionKey = newKey
	km.keyID = uuid.New().String()
	return km.saveKey()
}

func (km *KeyManager) saveKey() error {
	keyPath := getKeyPath()
	keyDir := filepath.Dir(keyPath)
	if err := os.MkdirAll(keyDir, 0700); err != nil {
		return err
	}

	keyHex := hex.EncodeToString(km.encryptionKey)
	data := km.keyID + ":" + keyHex
	return os.WriteFile(keyPath, []byte(data), 0600)
}

func (km *KeyManager) loadKey() error {
	keyPath := getKeyPath()
	data, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}

	content := string(data)
	separatorIndex := -1
	for i, c := range content {
		if c == ':' {
			separatorIndex = i
			break
		}
	}

	if separatorIndex == -1 {
		return os.ErrInvalid
	}

	km.keyID = content[:separatorIndex]
	keyHex := content[separatorIndex+1:]
	keyBytes, err := hex.DecodeString(keyHex)
	if err != nil {
		return err
	}

	km.encryptionKey = keyBytes
	log.Infof("Loaded encryption key with ID: %s", km.keyID)
	return nil
}

func getKeyPath() string {
	homeDir, _ := os.UserHomeDir()
	return filepath.Join(homeDir, ".db-security-gateway", ".sm4.key")
}

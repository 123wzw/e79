package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tjfoc/gmsm/sm4"
)

const (
	encryptCacheSize = 5000
	cipherPoolSize   = 32
)

type SM4CipherV2 struct {
	key         []byte
	cipherPool  chan cipher.Block
	encryptCache *encryptLRUCache
	stats       *CryptoStats
}

type CryptoStats struct {
	TotalEncrypt    int64
	TotalDecrypt    int64
	CacheHits       int64
	CacheMisses     int64
	PoolHits        int64
	PoolMisses      int64
}

type encryptLRUCache struct {
	items map[string]*cacheEntry
	order []string
	size  int
	mu    sync.Mutex
}

type cacheEntry struct {
	value      string
	lastUsed   time.Time
	accessCount int
}

func NewSM4CipherV2(key []byte) *SM4CipherV2 {
	c := &SM4CipherV2{
		key:          key,
		cipherPool:   make(chan cipher.Block, cipherPoolSize),
		encryptCache: newEncryptLRUCache(encryptCacheSize),
		stats:        &CryptoStats{},
	}

	for i := 0; i < cipherPoolSize/2; i++ {
		if block, err := sm4.NewCipher(key); err == nil {
			c.cipherPool <- block
		}
	}

	return c
}

func newEncryptLRUCache(size int) *encryptLRUCache {
	return &encryptLRUCache{
		items: make(map[string]*cacheEntry, size),
		order: make([]string, 0, size),
		size:  size,
	}
}

func (c *SM4CipherV2) getCipher() (cipher.Block, bool) {
	select {
	case block := <-c.cipherPool:
		atomic.AddInt64(&c.stats.PoolHits, 1)
		return block, true
	default:
		atomic.AddInt64(&c.stats.PoolMisses, 1)
		block, err := sm4.NewCipher(c.key)
		if err != nil {
			return nil, false
		}
		return block, true
	}
}

func (c *SM4CipherV2) returnCipher(block cipher.Block) {
	select {
	case c.cipherPool <- block:
	default:
	}
}

func (c *SM4CipherV2) Encrypt(plaintext string) (string, error) {
	atomic.AddInt64(&c.stats.TotalEncrypt, 1)

	if plaintext == "" {
		return plaintext, nil
	}

	if cached, hit := c.encryptCache.Get(plaintext); hit {
		atomic.AddInt64(&c.stats.CacheHits, 1)
		return cached, nil
	}

	atomic.AddInt64(&c.stats.CacheMisses, 1)

	block, ok := c.getCipher()
	if !ok {
		return "", errors.New("failed to create cipher")
	}
	defer c.returnCipher(block)

	plainBytes := []byte(plaintext)
	plainBytes = pkcs7Padding(plainBytes, block.BlockSize())

	ciphertext := make([]byte, block.BlockSize()+len(plainBytes))
	iv := ciphertext[:block.BlockSize()]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext[block.BlockSize():], plainBytes)

	result := base64.StdEncoding.EncodeToString(ciphertext)
	c.encryptCache.Set(plaintext, result)

	return result, nil
}

func (c *SM4CipherV2) Decrypt(ciphertext string) (string, error) {
	atomic.AddInt64(&c.stats.TotalDecrypt, 1)

	cipherBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, ok := c.getCipher()
	if !ok {
		return "", errors.New("failed to create cipher")
	}
	defer c.returnCipher(block)

	blockSize := block.BlockSize()
	if len(cipherBytes) < blockSize {
		return "", errors.New("ciphertext too short")
	}

	iv := cipherBytes[:blockSize]
	cipherBytes = cipherBytes[blockSize:]

	if len(cipherBytes)%blockSize != 0 {
		return "", errors.New("invalid ciphertext length")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	mode.CryptBlocks(cipherBytes, cipherBytes)

	plainBytes, err := pkcs7Unpadding(cipherBytes)
	if err != nil {
		return "", err
	}

	return string(plainBytes), nil
}

func (c *encryptLRUCache) Get(key string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	entry, exists := c.items[key]
	if !exists {
		return "", false
	}

	entry.lastUsed = time.Now()
	entry.accessCount++
	return entry.value, true
}

func (c *encryptLRUCache) Set(key, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.items[key]; exists {
		c.items[key].value = value
		c.items[key].lastUsed = time.Now()
		return
	}

	if len(c.items) >= c.size {
		c.evict()
	}

	c.items[key] = &cacheEntry{
		value:      value,
		lastUsed:   time.Now(),
		accessCount: 1,
	}
	c.order = append(c.order, key)
}

func (c *encryptLRUCache) evict() {
	if len(c.order) == 0 {
		return
	}

	minScore := int64(^uint64(0) >> 1)
	minIndex := 0
	now := time.Now()

	for i, key := range c.order {
		if entry, exists := c.items[key]; exists {
			score := int64(entry.accessCount) - now.Sub(entry.lastUsed).Milliseconds()/1000
			if score < minScore {
				minScore = score
				minIndex = i
			}
		}
	}

	keyToRemove := c.order[minIndex]
	delete(c.items, keyToRemove)
	c.order = append(c.order[:minIndex], c.order[minIndex+1:]...)
}

func (c *encryptLRUCache) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.items = make(map[string]*cacheEntry, c.size)
	c.order = make([]string, 0, c.size)
}

func (c *SM4CipherV2) GetStats() *CryptoStats {
	return &CryptoStats{
		TotalEncrypt: atomic.LoadInt64(&c.stats.TotalEncrypt),
		TotalDecrypt: atomic.LoadInt64(&c.stats.TotalDecrypt),
		CacheHits:    atomic.LoadInt64(&c.stats.CacheHits),
		CacheMisses:  atomic.LoadInt64(&c.stats.CacheMisses),
		PoolHits:     atomic.LoadInt64(&c.stats.PoolHits),
		PoolMisses:   atomic.LoadInt64(&c.stats.PoolMisses),
	}
}

func (c *SM4CipherV2) GetCacheHitRate() float64 {
	hits := atomic.LoadInt64(&c.stats.CacheHits)
	misses := atomic.LoadInt64(&c.stats.CacheMisses)
	total := hits + misses
	if total == 0 {
		return 0
	}
	return float64(hits) / float64(total)
}

func (c *SM4CipherV2) EncryptBatch(plaintexts []string) ([]string, error) {
	results := make([]string, len(plaintexts))
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	workerCount := 8
	chunkSize := (len(plaintexts) + workerCount - 1) / workerCount

	for i := 0; i < len(plaintexts); i += chunkSize {
		end := i + chunkSize
		if end > len(plaintexts) {
			end = len(plaintexts)
		}

		wg.Add(1)
		go func(start, e int) {
			defer wg.Done()
			for j := start; j < e; j++ {
				result, err := c.Encrypt(plaintexts[j])
				if err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				results[j] = result
			}
		}(i, end)
	}

	wg.Wait()
	return results, firstErr
}

func (c *SM4CipherV2) ClearCache() {
	c.encryptCache.Clear()
}

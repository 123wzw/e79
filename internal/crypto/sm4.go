package crypto

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"

	"github.com/tjfoc/gmsm/sm4"
)

type SM4Cipher struct {
	key []byte
}

func NewSM4Cipher(key []byte) *SM4Cipher {
	return &SM4Cipher{key: key}
}

func (s *SM4Cipher) Encrypt(plaintext string) (string, error) {
	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", err
	}

	plainBytes := []byte(plaintext)
	plainBytes = pkcs7Padding(plainBytes, block.BlockSize())

	ciphertext := make([]byte, block.BlockSize()+len(plainBytes))
	iv := ciphertext[:block.BlockSize()]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}

	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext[block.BlockSize():], plainBytes)

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func (s *SM4Cipher) Decrypt(ciphertext string) (string, error) {
	cipherBytes, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := sm4.NewCipher(s.key)
	if err != nil {
		return "", err
	}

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

func pkcs7Padding(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padText := make([]byte, padding)
	for i := range padText {
		padText[i] = byte(padding)
	}
	return append(data, padText...)
}

func pkcs7Unpadding(data []byte) ([]byte, error) {
	length := len(data)
	if length == 0 {
		return nil, errors.New("empty data")
	}
	padding := int(data[length-1])
	if padding < 1 || padding > length {
		return nil, errors.New("invalid padding")
	}
	return data[:length-padding], nil
}

func GenerateKey() ([]byte, error) {
	key := make([]byte, sm4.BlockSize)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return key, nil
}

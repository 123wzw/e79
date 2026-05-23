package config

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Proxy    ProxyConfig    `yaml:"proxy"`
	API      APIConfig      `yaml:"api"`
	Database DatabaseConfig `yaml:"database"`
	Security SecurityConfig `yaml:"security"`
}

type ProxyConfig struct {
	Enabled    bool   `yaml:"enabled"`
	ListenAddr string `yaml:"listen_addr"`
	ListenPort int    `yaml:"listen_port"`
	DBType     string `yaml:"db_type"`
}

type APIConfig struct {
	Addr string `yaml:"addr"`
	Port int    `yaml:"port"`
}

type DatabaseConfig struct {
	Type     string `yaml:"type"`
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	User     string `yaml:"user"`
	Password string `yaml:"password"`
	DBName   string `yaml:"dbname"`
}

type SecurityConfig struct {
	EnableEncryption bool             `yaml:"enable_encryption"`
	EnableMasking    bool             `yaml:"enable_masking"`
	EncryptionFields []EncryptionField `yaml:"encryption_fields"`
}

type EncryptionField struct {
	Table  string `yaml:"table"`
	Column string `yaml:"column"`
}

func Load() (*Config, error) {
	cfg := getDefaultConfig()

	configPath := getConfigPath()
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		if err := saveConfig(cfg, configPath); err != nil {
			return nil, err
		}
		return cfg, nil
	}

	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil, err
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func Save(cfg *Config) error {
	configPath := getConfigPath()
	return saveConfig(cfg, configPath)
}

func getDefaultConfig() *Config {
	return &Config{
		Proxy: ProxyConfig{
			Enabled:    false,
			ListenAddr: "127.0.0.1",
			ListenPort: 3307,
			DBType:     "mysql",
		},
		API: APIConfig{
			Addr: "127.0.0.1",
			Port: 18795,
		},
		Database: DatabaseConfig{
			Type:     "mysql",
			Host:     "127.0.0.1",
			Port:     3306,
			User:     "root",
			Password: "",
			DBName:   "",
		},
		Security: SecurityConfig{
			EnableEncryption: true,
			EnableMasking:    true,
			EncryptionFields: []EncryptionField{},
		},
	}
}

func getConfigPath() string {
	homeDir, _ := os.UserHomeDir()
	configDir := filepath.Join(homeDir, ".db-security-gateway")
	os.MkdirAll(configDir, 0700)
	return filepath.Join(configDir, "config.yaml")
}

func saveConfig(cfg *Config, path string) error {
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

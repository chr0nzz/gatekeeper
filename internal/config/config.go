package config

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/caarlos0/env/v11"
)

// Config holds infrastructure-level configuration that cannot change without a restart.
type Config struct {
	Port      int `env:"PORT" envDefault:"8282"`
	AdminPort int `env:"ADMIN_PORT" envDefault:"8283"`

	BaseURL       string `env:"BASE_URL,required"`
	AdminURL      string `env:"ADMIN_URL"`
	AdminBasePath string `env:"ADMIN_BASE_PATH"`

	RedirectAllowedHosts []string `env:"REDIRECT_ALLOWED_HOSTS"`

	TrustedProxies   []string `env:"TRUSTED_PROXIES"`
	TrustedProxyNets []netip.Prefix

	SecretKey string `env:"SECRET_KEY,required"`

	DBPath string `env:"DB_PATH" envDefault:"/data/gatekeeper.db"`

	SMTPHost     string `env:"SMTP_HOST"`
	SMTPPort     int    `env:"SMTP_PORT" envDefault:"587"`
	SMTPUsername string `env:"SMTP_USERNAME"`
	SMTPPassword string `env:"SMTP_PASSWORD"`
	SMTPFrom     string `env:"SMTP_FROM"`
	SMTPTLS      string `env:"SMTP_TLS" envDefault:"starttls"`

	SessionTTLHours     int    `env:"SESSION_TTL_HOURS" envDefault:"8"`
	AllowedEmailDomains string `env:"ALLOWED_EMAIL_DOMAINS"`
	CookieDomain        string `env:"COOKIE_DOMAIN"`

	RegistrationMode           string `env:"REGISTRATION_MODE" envDefault:"disabled"`
	RegistrationAllowedDomains string `env:"REGISTRATION_ALLOWED_DOMAINS"`

	GitHubClientID      string `env:"GITHUB_CLIENT_ID"`
	GitHubClientSecret  string `env:"GITHUB_CLIENT_SECRET"`
	GoogleClientID      string `env:"GOOGLE_CLIENT_ID"`
	GoogleClientSecret  string `env:"GOOGLE_CLIENT_SECRET"`
	DiscordClientID     string `env:"DISCORD_CLIENT_ID"`
	DiscordClientSecret string `env:"DISCORD_CLIENT_SECRET"`

	LogLevel string `env:"LOG_LEVEL" envDefault:"info"`
}

// Load parses and validates configuration from environment variables.
func Load() (*Config, error) {
	cfg := &Config{}
	if err := env.Parse(cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	if len(cfg.SecretKey) < 32 {
		return nil, fmt.Errorf("SECRET_KEY must be at least 32 characters")
	}
	for _, entry := range cfg.TrustedProxies {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		prefix, err := parseProxy(entry)
		if err != nil {
			return nil, fmt.Errorf("TRUSTED_PROXIES: %q is not an IP address or range", entry)
		}
		cfg.TrustedProxyNets = append(cfg.TrustedProxyNets, prefix)
	}
	switch cfg.RegistrationMode {
	case "disabled", "open", "approval", "invite_only":
	default:
		slog.Warn("REGISTRATION_MODE is not a known mode, using disabled", "value", cfg.RegistrationMode)
		cfg.RegistrationMode = "disabled"
	}
	switch cfg.SMTPTLS {
	case "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("SMTP_TLS must be starttls, tls, or none")
	}
	return cfg, nil
}

func parseProxy(entry string) (netip.Prefix, error) {
	if strings.Contains(entry, "/") {
		p, err := netip.ParsePrefix(entry)
		return p.Masked(), err
	}
	ip, err := netip.ParseAddr(entry)
	if err != nil {
		return netip.Prefix{}, err
	}
	ip = ip.Unmap().WithZone("")
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

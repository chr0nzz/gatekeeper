package oidc

import (
	"net/http"
	"slices"

	"github.com/zitadel/oidc/v3/pkg/oidc"
	"github.com/zitadel/oidc/v3/pkg/op"
)

// NewProvider makes the OIDC provider, with a discovery document that lists only what works.
func NewProvider(storage *Storage, issuer string, key [32]byte) (*op.Provider, error) {
	var provider *op.Provider
	discovery := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != oidc.DiscoveryEndpoint {
				next.ServeHTTP(w, r)
				return
			}
			config := op.CreateDiscoveryConfig(op.ContextWithIssuer(r.Context(), issuer), provider, storage)
			config.ResponseTypesSupported = []string{string(oidc.ResponseTypeCode)}
			config.GrantTypesSupported = slices.DeleteFunc(config.GrantTypesSupported, func(g oidc.GrantType) bool {
				return g == oidc.GrantTypeImplicit || g == oidc.GrantTypeBearer
			})
			secret := []oidc.AuthMethod{oidc.AuthMethodBasic, oidc.AuthMethodPost}
			config.TokenEndpointAuthMethodsSupported = secret
			config.RevocationEndpointAuthMethodsSupported = secret
			config.DeviceAuthorizationEndpoint = ""
			op.Discover(w, config)
		})
	}
	provider, err := op.NewProvider(
		&op.Config{
			CryptoKey:             key,
			GrantTypeRefreshToken: true,
			AuthMethodPost:        true,
			CodeMethodS256:        true,
			SupportedScopes:       []string{oidc.ScopeOpenID, oidc.ScopeProfile, oidc.ScopeEmail, oidc.ScopeOfflineAccess},
			SupportedClaims:       []string{"sub", "aud", "exp", "iat", "iss", "auth_time", "nonce", "c_hash", "at_hash", "azp", "name", "preferred_username", "email", "email_verified", "groups"},
		},
		storage,
		op.StaticIssuer(issuer),
		op.WithAllowInsecure(),
		op.WithHttpInterceptors(discovery),
	)
	return provider, err
}

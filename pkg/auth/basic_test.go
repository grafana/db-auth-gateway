// SPDX-License-Identifier: AGPL-3.0-only

package auth

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

func TestBasicConfigRejectsInvalidYAML(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("secret"), 10)
	require.NoError(t, err)
	user := "  alice:\n    bcrypt_hash: '" + string(hash) + "'\n    assignments:\n      - tenant_id: team-a\n        scopes: [profiles:read]\n"
	valid := "users:\n" + user
	for name, input := range map[string]string{
		"no users":                "users: {}",
		"duplicate user":          valid + user,
		"unknown field":           strings.Replace(valid, "bcrypt_hash", "password", 1),
		"multiple docs":           valid + "---\n{}\n",
		"numeric tenant":          strings.Replace(valid, "team-a", "123", 1),
		"invalid tenant":          strings.Replace(valid, "team-a", "a|b", 1),
		"missing tenant":          strings.Replace(valid, "tenant_id: team-a\n        scopes:", "scopes:", 1),
		"empty scopes":            strings.Replace(valid, "profiles:read", "", 1),
		"admin with tenant":       strings.Replace(valid, "profiles:read", "profiles:admin", 1),
		"empty tenant with read":  strings.Replace(valid, "tenant_id: team-a", `tenant_id: ""`, 1),
		"mixed tenantless scopes": strings.Replace(strings.Replace(valid, "tenant_id: team-a", `tenant_id: ""`, 1), "[profiles:read]", "[profiles:admin, profiles:read]", 1),
		"null scope":              strings.Replace(valid, "profiles:read", "profiles:read, null", 1),
		"malformed hash":          strings.Replace(valid, string(hash), "plaintext", 1),
		"out of range cost":       strings.Replace(valid, "$10$", "$09$", 1),
	} {
		t.Run(name, func(t *testing.T) {
			a, err := loadBasicConfig(strings.NewReader(input))
			require.Error(t, err)
			require.Nil(t, a)
			require.NotContains(t, err.Error(), string(hash))
		})
	}
}

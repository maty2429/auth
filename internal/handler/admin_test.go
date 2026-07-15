package handler

import (
	"testing"

	"auth-service/internal/domain"
)

func TestAdminPolicyProjectScoped(t *testing.T) {
	claims := &domain.AccessTokenClaims{
		Projects: []domain.TokenProject{{ProjectID: 10, RoleID: 2}},
	}
	if !canAdminProject(claims, 10) {
		t.Fatal("project admin should administer own project")
	}
	if canAdminProject(claims, 20) {
		t.Fatal("project admin should not administer another project")
	}
	if isSuperAdmin(claims) {
		t.Fatal("project admin should not be super admin")
	}
}

func TestAdminPolicySuperAdminGlobal(t *testing.T) {
	claims := &domain.AccessTokenClaims{
		GlobalRoles: []int16{1},
	}
	if !isSuperAdmin(claims) {
		t.Fatal("role 1 should be super admin")
	}
	if !canAdminProject(claims, 10) {
		t.Fatal("super admin should administer every project")
	}
}

func TestProjectSuperAdminIsNotPlatformAdmin(t *testing.T) {
	claims := &domain.AccessTokenClaims{Projects: []domain.TokenProject{{ProjectID: 20, RoleID: 1}}}
	if isSuperAdmin(claims) {
		t.Fatal("project role 1 must not grant platform administration")
	}
}

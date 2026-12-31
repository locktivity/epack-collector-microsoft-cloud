package collector

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/locktivity/epack-collector-microsoft-cloud/internal/microsoft"
	"github.com/locktivity/epack/componentsdk"
)

// The IDs of the built-in Azure roles that make a user an admin. Each can
// change who has access to the subscription, or change or delete any
// resource in it.
const (
	azureOwnerRoleDefinitionID                   = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	azureContributorRoleDefinitionID             = "b24988ac-6180-42a0-ab88-20f7382dd24c"
	azureUserAccessAdministratorRoleDefinitionID = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
	azureRBACAdministratorRoleDefinitionID       = "f58310d9-a9f6-439a-9e8d-f62e7b41a168"
)

func isAzureAdminRole(roleDefinitionGUID string) bool {
	switch roleDefinitionGUID {
	case azureOwnerRoleDefinitionID, azureContributorRoleDefinitionID,
		azureUserAccessAdministratorRoleDefinitionID, azureRBACAdministratorRoleDefinitionID:
		return true
	}
	return false
}

// coversSubscription reports whether a role assignment covers the whole
// subscription: its scope is the subscription or above it, such as a
// management group, rather than a resource group or resource inside it.
func coversSubscription(assignment microsoft.ARMRoleAssignment) bool {
	parts := strings.Split(strings.Trim(assignment.Properties.Scope, "/"), "/")
	return len(parts) <= 2 || !strings.EqualFold(parts[0], "subscriptions")
}

// readOnlyRoleDefinitionIDs are the built-in Azure roles that only read. A
// service principal with any other role counts as having write access, and
// so does one with a custom role.
var readOnlyRoleDefinitionIDs = map[string]struct{}{
	"acdd72a7-3385-48ef-bd42-f606fba81ae7": {}, // Reader
	"39bc4728-0917-49c7-9d2c-d95423bc2eb4": {}, // Security Reader
	"43d0d8ad-25c7-4714-9337-8ba259a9fe05": {}, // Monitoring Reader
	"fa23ad8b-c56e-40d8-ac0c-ce449e1d2c64": {}, // Billing Reader
	"72fafb9e-0641-4937-9268-a91bfd8191a3": {}, // Cost Management Reader
	"73c42c96-874c-492b-b04d-ab87d138a893": {}, // Log Analytics Reader
}

// collectRBAC returns the owner counts and the role assignments they are
// taken from, or why the assignments could not be read.
func (c *Collector) collectRBAC(ctx context.Context, level componentsdk.Level, scope subscriptionScope, diagnostics *Diagnostics) (*AzureRBAC, []microsoft.ARMRoleAssignment, *missing) {
	assignments, err := c.arm.RoleAssignments(ctx, scope.id)
	if err != nil {
		diagnostics.warnSubscription("RBAC role assignments", scope.name, err)
		why := failed(err)
		c.gaps.leaveOut(azurePath, why, scope.pointer("rbac"))
		if level.AtLeast(componentsdk.LevelAudit) {
			c.gaps.leaveOut(azurePath, why, scope.pointer("role_assignments"))
		}
		return nil, nil, why
	}
	return ownerCounts(assignments), assignments, nil
}

func ownerCounts(assignments []microsoft.ARMRoleAssignment) *AzureRBAC {
	out := &AzureRBAC{}
	for _, assignment := range assignments {
		if !coversSubscription(assignment) || !isOwnerRoleDefinitionID(assignment.Properties.RoleDefinitionID) {
			continue
		}
		out.OwnerCount++
		if strings.EqualFold(assignment.Properties.PrincipalType, "ServicePrincipal") {
			out.OwnerServicePrincipalCount++
		}
	}
	return out
}

func isOwnerRoleDefinitionID(roleDefinitionID string) bool {
	return strings.HasSuffix(strings.ToLower(roleDefinitionID), "/"+azureOwnerRoleDefinitionID) ||
		strings.EqualFold(roleDefinitionID, azureOwnerRoleDefinitionID)
}

// roleDefinitionGUID returns the role's ID from a role definition's resource
// ID, in lower case.
func roleDefinitionGUID(roleDefinitionID string) string {
	id := strings.ToLower(roleDefinitionID)
	if i := strings.LastIndex(id, "/"); i >= 0 {
		id = id[i+1:]
	}
	return id
}

// AzureRoleAssignment is one Azure role assignment that applies to a
// subscription, at the audit level.
type AzureRoleAssignment struct {
	RoleName      *string `json:"role_name"`
	RoleID        string  `json:"role_id"`
	PrincipalName *string `json:"principal_name"`
	PrincipalID   string  `json:"principal_id"`
	PrincipalType string  `json:"principal_type"`
	Scope         string  `json:"scope"`
}

// azureRoleNames holds the names of the Azure roles read so far, by GUID. A
// built-in role has the same GUID in every subscription, and so has a custom
// role in each one it can be assigned in, so a run reads each role once.
type azureRoleNames map[string]string

// azureRoleRows names the role and principal in each of a subscription's
// role assignments. The gap for the names a failed read left out is on the
// list. A principal the collector doesn't look up, such as a group, has a
// null name and no gap.
func (c *Collector) azureRoleRows(ctx context.Context, scope subscriptionScope, assignments []microsoft.ARMRoleAssignment, names azureRoleNames, principals directoryPrincipals, diagnostics *Diagnostics) []AzureRoleAssignment {
	unread := map[string]error{}
	var unnamedRoles, unnamedPrincipals int
	var roleMiss, principalMiss *missing
	rows := make([]AzureRoleAssignment, 0, len(assignments))
	for _, assignment := range assignments {
		p := assignment.Properties
		roleID := roleDefinitionGUID(p.RoleDefinitionID)
		if _, ok := names[roleID]; !ok && unread[roleID] == nil {
			role, err := c.arm.RoleDefinition(ctx, scope.id, roleID)
			if err != nil {
				unread[roleID] = err
				roleMiss = firstMissing(roleMiss, failed(err))
			} else {
				names[roleID] = role.Properties.RoleName
			}
		}
		if unread[roleID] != nil {
			unnamedRoles++
		}
		principal := principals.byID[p.PrincipalID]
		if principal.name == "" {
			if why := principals.unread(p.PrincipalType); why != nil {
				unnamedPrincipals++
				principalMiss = firstMissing(principalMiss, why)
			}
		}
		rows = append(rows, AzureRoleAssignment{
			RoleName: textOrNull(names[roleID]), RoleID: roleID,
			PrincipalName: textOrNull(principal.name), PrincipalID: p.PrincipalID, PrincipalType: azurePrincipalType(p.PrincipalType),
			Scope: p.Scope,
		})
	}
	if roleMiss != nil {
		diagnostics.warnSubscription("RBAC role definitions", scope.name, roleMiss.err)
	}
	c.gaps.listPartly(azurePath, unnamedRoles, roleMiss, scope.pointer("role_assignments"))
	c.gaps.listPartly(azurePath, unnamedPrincipals, principalMiss, scope.pointer("role_assignments"))
	slices.SortFunc(rows, func(a, b AzureRoleAssignment) int {
		return cmp.Or(compareText(a.RoleName, b.RoleName), compareText(a.PrincipalName, b.PrincipalName),
			strings.Compare(a.RoleID, b.RoleID), strings.Compare(a.PrincipalID, b.PrincipalID), strings.Compare(a.Scope, b.Scope))
	})
	return rows
}

// azurePrincipalType gives Azure's principal types the names the directory
// role rows use. A type the collector doesn't know keeps Azure's name.
// https://learn.microsoft.com/en-us/rest/api/authorization/role-assignments/list-for-subscription#principaltype
func azurePrincipalType(principalType string) string {
	switch strings.ToLower(principalType) {
	case "user":
		return principalUser
	case "group":
		return principalGroup
	case "serviceprincipal":
		return principalServicePrincipal
	case "foreigngroup":
		return "foreign_group"
	case "device":
		return "device"
	}
	return principalType
}

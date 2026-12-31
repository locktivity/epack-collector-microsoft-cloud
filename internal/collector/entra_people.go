package collector

import (
	"cmp"
	"slices"
	"strings"

	"github.com/locktivity/epack-collector-microsoft-cloud/internal/microsoft"
)

// DirectoryUser is one user account in the tenant, at the audit level.
type DirectoryUser struct {
	UserPrincipalName           *string `json:"user_principal_name"`
	Enabled                     *bool   `json:"enabled"`
	UserType                    *string `json:"user_type"`
	MFARegistered               *bool   `json:"mfa_registered"`
	PhishingResistantRegistered *bool   `json:"phishing_resistant_registered"`
}

// DirectoryRoleAssignment is one directory role a user, group or app has, or
// is eligible for, at the audit level.
type DirectoryRoleAssignment struct {
	RoleName      *string `json:"role_name"`
	RoleID        string  `json:"role_id"`
	Privileged    *bool   `json:"privileged"`
	PrincipalName *string `json:"principal_name"`
	PrincipalID   string  `json:"principal_id"`
	PrincipalType *string `json:"principal_type"`
	Scope         *string `json:"scope"`
}

// The principal types the role assignment rows use.
const (
	principalUser             = "user"
	principalGroup            = "group"
	principalServicePrincipal = "service_principal"
)

// unlistedUsers is the detail of the gap on each user's MFA registration
// when the tenant has enabled users and none of them are in the registration
// report.
const unlistedUsers = "None of the tenant's enabled users are in Microsoft's MFA registration report yet. Their MFA registration is unknown."

// unnamedUsers is the detail of the gap on the user list when Microsoft
// Graph returns a user with no user principal name.
const unnamedUsers = "Microsoft Graph returned no user principal name for some users."

// directoryUsers lists the tenant's users by user principal name. A user the
// registration report leaves out, as it does every disabled account, has no
// MFA values. When the report was not read or lists no enabled user, no user
// has them, and the gap is on the list.
func (c *Collector) directoryUsers(users []microsoft.User, registrations []microsoft.UserRegistrationDetail, registrationsMiss *missing) []DirectoryUser {
	registered := map[string]microsoft.UserRegistrationDetail{}
	for _, registration := range registrations {
		if registration.ID != "" {
			registered[registration.ID] = registration
		}
	}
	users = slices.Clone(users)
	slices.SortFunc(users, func(a, b microsoft.User) int {
		return cmp.Or(strings.Compare(a.UserPrincipalName, b.UserPrincipalName), strings.Compare(a.ID, b.ID))
	})
	enabled, listed, unnamed := 0, 0, 0
	rows := make([]DirectoryUser, 0, len(users))
	for _, user := range users {
		if user.UserPrincipalName == "" {
			unnamed++
		}
		row := DirectoryUser{
			UserPrincipalName: textOrNull(user.UserPrincipalName),
			Enabled:           user.AccountEnabled,
			UserType:          textOrNull(strings.ToLower(user.UserType)),
		}
		registration, ok := registered[user.ID]
		if ok {
			row.MFARegistered = boolPtr(registration.IsMFARegistered)
			row.PhishingResistantRegistered = boolPtr(hasPhishingResistantMethod(registration.MethodsRegistered))
		}
		if !user.Disabled() {
			enabled++
			if ok {
				listed++
			}
		}
		rows = append(rows, row)
	}
	why := registrationsMiss
	if why == nil && enabled > 0 && listed == 0 {
		why = vendorError(unlistedUsers)
	}
	c.gaps.listPartly(entraPath, len(rows), why, "/directory_users")
	c.gaps.listPartly(entraPath, unnamed, notRead(unnamedUsers), "/directory_users")
	return rows
}

// directoryPrincipal is the name and type of a user, group or service
// principal. A user's name is its user principal name, and the others' is
// their display name.
type directoryPrincipal struct {
	name string
	kind string
}

// directoryPrincipals holds the principals the collector can name, by object
// ID, with why the user and service principal lists could not be read. It
// has no managed identities, and a group only when it has a directory role.
type directoryPrincipals struct {
	byID                  map[string]directoryPrincipal
	usersMiss             *missing
	servicePrincipalsMiss *missing
}

func newDirectoryPrincipals(users []microsoft.User, usersMiss *missing, apps appCredentials, assignments []microsoft.UnifiedRoleAssignment) directoryPrincipals {
	out := directoryPrincipals{byID: map[string]directoryPrincipal{}, usersMiss: usersMiss, servicePrincipalsMiss: apps.servicePrincipalsMiss}
	for _, assignment := range assignments {
		if p := assignment.Principal; p != nil {
			switch strings.ToLower(p.ODataType) {
			case "#microsoft.graph.user":
				out.byID[assignment.PrincipalID] = directoryPrincipal{name: p.UserPrincipalName, kind: principalUser}
			case "#microsoft.graph.group":
				out.byID[assignment.PrincipalID] = directoryPrincipal{name: p.DisplayName, kind: principalGroup}
			case "#microsoft.graph.serviceprincipal":
				out.byID[assignment.PrincipalID] = directoryPrincipal{name: p.DisplayName, kind: principalServicePrincipal}
			}
		}
	}
	for id, sp := range apps.servicePrincipals {
		out.byID[id] = directoryPrincipal{name: sp.DisplayName, kind: principalServicePrincipal}
	}
	for _, user := range users {
		if user.ID != "" {
			out.byID[user.ID] = directoryPrincipal{name: user.UserPrincipalName, kind: principalUser}
		}
	}
	return out
}

// unread returns why the list that names principals of an Azure principal
// type could not be read, or nil when it was read or there is none.
func (p directoryPrincipals) unread(principalType string) *missing {
	switch azurePrincipalType(principalType) {
	case principalUser:
		return p.usersMiss
	case principalServicePrincipal:
		return p.servicePrincipalsMiss
	}
	return nil
}

// directoryRoles gives each directory role's name and whether it is
// privileged.
type directoryRoles struct {
	names      map[string]string
	privileged privilegedRoles
}

func newDirectoryRoles(definitions []microsoft.UnifiedRoleDefinition) directoryRoles {
	out := directoryRoles{names: map[string]string{}, privileged: classifyRoles(definitions)}
	for _, definition := range definitions {
		for _, id := range []string{definition.ID, definition.TemplateID} {
			if id != "" && definition.DisplayName != "" {
				out.names[id] = definition.DisplayName
			}
		}
	}
	return out
}

// undefinedRole is the detail of the gap on a role assignment list when the
// role definitions don't name or classify a role in it.
const undefinedRole = "Microsoft Graph's role definitions give no name or no privileged classification for some of these roles."

// heldRole is a directory role assignment or eligibility schedule before
// its role and principal are named.
type heldRole struct {
	roleID, principalID, scope string
}

// directoryRoleRows names each role and principal in held. A principal that
// can't be named has a null name and type. The gap for the names that a
// failed user read left out, and for roles the definitions leave out, is on
// the list at pointer.
func (c *Collector) directoryRoleRows(held []heldRole, roles directoryRoles, principals directoryPrincipals, pointer string) []DirectoryRoleAssignment {
	var unnamed, undefined int
	rows := make([]DirectoryRoleAssignment, 0, len(held))
	for _, h := range held {
		row := DirectoryRoleAssignment{RoleName: textOrNull(roles.names[h.roleID]), RoleID: h.roleID, PrincipalID: h.principalID, Scope: textOrNull(h.scope)}
		if privileged, classified := roles.privileged.classify(h.roleID); classified {
			row.Privileged = &privileged
		}
		if row.RoleName == nil || row.Privileged == nil {
			undefined++
		}
		principal, ok := principals.byID[h.principalID]
		if ok {
			row.PrincipalName, row.PrincipalType = textOrNull(principal.name), textOrNull(principal.kind)
		} else if principals.usersMiss != nil {
			unnamed++
		}
		rows = append(rows, row)
	}
	c.gaps.listPartly(entraPath, unnamed, principals.usersMiss, pointer)
	c.gaps.listPartly(entraPath, undefined, notRead(undefinedRole), pointer)
	slices.SortFunc(rows, func(a, b DirectoryRoleAssignment) int {
		return cmp.Or(compareText(a.RoleName, b.RoleName), compareText(a.PrincipalName, b.PrincipalName),
			strings.Compare(a.RoleID, b.RoleID), strings.Compare(a.PrincipalID, b.PrincipalID), compareText(a.Scope, b.Scope))
	})
	return rows
}

func activeRoles(assignments []microsoft.UnifiedRoleAssignment) []heldRole {
	out := make([]heldRole, 0, len(assignments))
	for _, a := range assignments {
		out = append(out, heldRole{roleID: roleTemplateIDFromAssignment(a), principalID: a.PrincipalID, scope: cmp.Or(a.DirectoryScopeID, a.AppScopeID)})
	}
	return out
}

func eligibleRoles(schedules []microsoft.UnifiedRoleEligibilitySchedule) []heldRole {
	out := make([]heldRole, 0, len(schedules))
	for _, s := range schedules {
		out = append(out, heldRole{roleID: roleTemplateIDFromSchedule(s), principalID: s.PrincipalID, scope: cmp.Or(s.DirectoryScopeID, s.AppScopeID)})
	}
	return out
}

func textOrNull(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// compareText orders null after any text.
func compareText(a, b *string) int {
	switch {
	case a == nil && b == nil:
		return 0
	case a == nil:
		return 1
	case b == nil:
		return -1
	}
	return strings.Compare(*a, *b)
}

package collector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/locktivity/epack-collector-microsoft-cloud/internal/microsoft"
	"github.com/locktivity/epack/componentsdk"
)

const testCustomRoleID = "0d1c2b3a-1111-4222-8333-444455556666"

func forbidden(service string) error {
	return &microsoft.APIError{Service: service, StatusCode: http.StatusForbidden, Route: "/denied"}
}

// collectPeople runs the fakes at a level and returns the result with the
// gaps it recorded.
func collectPeople(t *testing.T, graph *fakeGraph, arm *fakeARM, level componentsdk.Level) (*Result, *componentsdk.Recorder) {
	t.Helper()
	rec := &componentsdk.Recorder{}
	cfg := testConfig()
	cfg.GraphClient, cfg.ARMClient, cfg.Recorder = graph, arm, rec
	return collectTestResultAtLevel(t, cfg, level), rec
}

func rowJSON(t *testing.T, rows any) []string {
	t.Helper()
	data, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	var items []json.RawMessage
	if err := json.Unmarshal(data, &items); err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, string(item))
	}
	return out
}

func assertRows(t *testing.T, rows any, want ...string) {
	t.Helper()
	if got := rowJSON(t, rows); !slices.Equal(got, want) {
		t.Fatalf("got rows\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Nothing that names a person, or says one exists, is written at trust, and
// no Azure role is read there.
func TestPeopleListsStartAtAudit(t *testing.T) {
	graph, arm := fakeGraphClient(), fakeARMClient()
	graph.usersErr = forbidden("graph")
	arm.roleAssignmentErrs = map[string]error{kitSubscriptionID: forbidden("arm")}
	for _, tc := range []struct {
		name  string
		graph *fakeGraph
		arm   *fakeARM
	}{{"clean", fakeGraphClient(), fakeARMClient()}, {"failed reads", graph, arm}} {
		t.Run(tc.name, func(t *testing.T) {
			result, rec := collectPeople(t, tc.graph, tc.arm, componentsdk.LevelTrust)
			entra, err := json.Marshal(result.Entra)
			if err != nil {
				t.Fatal(err)
			}
			azure, err := json.Marshal(result.Azure)
			if err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{`"directory_users"`, `"role_assignments"`, `"eligible_role_assignments"`, "contoso.com\""} {
				if strings.Contains(string(azure), key) || (key != "contoso.com\"" && strings.Contains(string(entra), key)) {
					t.Errorf("trust output has %s", key)
				}
			}
			for _, gap := range rec.Gaps() {
				if strings.HasSuffix(gap.Pointer, "/directory_users") || strings.HasSuffix(gap.Pointer, "role_assignments") {
					t.Errorf("trust recorded a gap at %s %s", gap.Path, gap.Pointer)
				}
			}
			if len(tc.arm.roleDefinitionReads) != 0 {
				t.Errorf("trust read Azure roles %v", tc.arm.roleDefinitionReads)
			}
		})
	}
}

func TestDirectoryUsers(t *testing.T) {
	enabled, disabled := true, false
	users := []microsoft.User{
		{ID: "3", UserPrincipalName: "zoe@contoso.com", AccountEnabled: &disabled, UserType: "Member"},
		{ID: "2", UserPrincipalName: "new@contoso.com", AccountEnabled: &enabled},
		{ID: "1", UserPrincipalName: "guest_example.com#EXT#@contoso.com", AccountEnabled: &enabled, UserType: "Guest"},
		{ID: "4", UserPrincipalName: "ada@contoso.com", AccountEnabled: &enabled, UserType: "Member"},
	}
	registrations := []microsoft.UserRegistrationDetail{
		{ID: "1"},
		{ID: "4", IsMFARegistered: true, MethodsRegistered: []string{"fido2SecurityKey"}},
	}
	rows := func(t *testing.T, users []microsoft.User, registrations []microsoft.UserRegistrationDetail, miss *missing) ([]DirectoryUser, *componentsdk.Recorder) {
		t.Helper()
		rec := &componentsdk.Recorder{}
		return (&Collector{gaps: newGapLog(rec)}).directoryUsers(users, registrations, miss), rec
	}

	t.Run("report read", func(t *testing.T) {
		got, rec := rows(t, users, registrations, nil)
		assertRows(t, got,
			`{"user_principal_name":"ada@contoso.com","enabled":true,"user_type":"member","mfa_registered":true,"phishing_resistant_registered":true}`,
			`{"user_principal_name":"guest_example.com#EXT#@contoso.com","enabled":true,"user_type":"guest","mfa_registered":false,"phishing_resistant_registered":false}`,
			`{"user_principal_name":"new@contoso.com","enabled":true,"user_type":null,"mfa_registered":null,"phishing_resistant_registered":null}`,
			`{"user_principal_name":"zoe@contoso.com","enabled":false,"user_type":"member","mfa_registered":null,"phishing_resistant_registered":null}`,
		)
		if len(rec.Gaps()) != 0 {
			t.Fatalf("expected no gaps, got %#v", rec.Gaps())
		}
	})
	t.Run("report denied", func(t *testing.T) {
		got, rec := rows(t, users, nil, failed(forbidden("graph")))
		if len(got) != 4 || got[0].MFARegistered != nil {
			t.Fatalf("expected four users without MFA values, got %#v", got)
		}
		assertGap(t, rec, entraPath, "/directory_users", componentsdk.CodePermissionDenied)
	})
	t.Run("report lists no enabled user", func(t *testing.T) {
		_, rec := rows(t, users, nil, nil)
		assertGap(t, rec, entraPath, "/directory_users", componentsdk.CodeVendorError)
	})
	t.Run("user without a name", func(t *testing.T) {
		got, rec := rows(t, []microsoft.User{{ID: "4", AccountEnabled: &enabled, UserType: "Member"}}, registrations, nil)
		if len(got) != 1 || got[0].UserPrincipalName != nil {
			t.Fatalf("expected one user with a null name, got %#v", got)
		}
		assertGap(t, rec, entraPath, "/directory_users", componentsdk.CodeNotRead)
	})
	t.Run("no users", func(t *testing.T) {
		got, rec := rows(t, nil, nil, nil)
		if got == nil || len(got) != 0 || len(rec.Gaps()) != 0 {
			t.Fatalf("expected an empty list and no gap, got %#v and %#v", got, rec.Gaps())
		}
	})
}

func TestDirectoryRoleRows(t *testing.T) {
	const helpdesk = "729827e3-9c14-49f7-bb1b-9608f156bbb8"
	graph := fakeGraphClient()
	graph.roleAssignments = []microsoft.UnifiedRoleAssignment{
		{ID: "1", PrincipalID: "u1", RoleDefinitionID: globalAdministratorTemplateID, DirectoryScopeID: "/"},
		{ID: "2", PrincipalID: "g1", RoleDefinitionID: globalAdministratorTemplateID, DirectoryScopeID: "/", Principal: &microsoft.DirectoryPrincipal{ODataType: "#microsoft.graph.group", ID: "g1", DisplayName: "Admins"}},
		{ID: "3", PrincipalID: "mi1", RoleDefinitionID: globalAdministratorTemplateID, DirectoryScopeID: "/", Principal: &microsoft.DirectoryPrincipal{ODataType: "#microsoft.graph.servicePrincipal", ID: "mi1", DisplayName: "backup-identity"}},
		{ID: "4", PrincipalID: "sp1", RoleDefinitionID: "not-privileged", AppScopeID: "/apps/1"},
		{ID: "5", PrincipalID: "deleted", RoleDefinitionID: "not-privileged", DirectoryScopeID: "/administrativeUnits/au1"},
	}
	graph.roleSchedules = []microsoft.UnifiedRoleEligibilitySchedule{
		{ID: "1", PrincipalID: "u2", RoleDefinitionID: globalAdministratorTemplateID, DirectoryScopeID: "/"},
		{ID: "2", PrincipalID: "g2", RoleDefinitionID: globalAdministratorTemplateID, DirectoryScopeID: "/"},
	}
	result, rec := collectPeople(t, graph, fakeARMClient(), componentsdk.LevelAudit)
	global := `{"role_name":"Global Administrator","role_id":"` + globalAdministratorTemplateID + `","privileged":true,`
	other := `{"role_name":"Printer Administrator","role_id":"not-privileged","privileged":false,`
	assertRows(t, result.Entra.RoleAssignments,
		global+`"principal_name":"Admins","principal_id":"g1","principal_type":"group","scope":"/"}`,
		global+`"principal_name":"ada@contoso.com","principal_id":"u1","principal_type":"user","scope":"/"}`,
		global+`"principal_name":"backup-identity","principal_id":"mi1","principal_type":"service_principal","scope":"/"}`,
		other+`"principal_name":"Payroll","principal_id":"sp1","principal_type":"service_principal","scope":"/apps/1"}`,
		other+`"principal_name":null,"principal_id":"deleted","principal_type":null,"scope":"/administrativeUnits/au1"}`,
	)
	assertRows(t, result.Entra.EligibleRoleAssignments,
		global+`"principal_name":"grace@contoso.com","principal_id":"u2","principal_type":"user","scope":"/"}`,
		global+`"principal_name":null,"principal_id":"g2","principal_type":null,"scope":"/"}`,
	)
	assertNoGap(t, rec, entraPath, "/role_assignments")
	assertNoGap(t, rec, entraPath, "/eligible_role_assignments")

	t.Run("role with no definition", func(t *testing.T) {
		graph := fakeGraphClient()
		graph.roleAssignments = []microsoft.UnifiedRoleAssignment{{ID: "1", PrincipalID: "u1", RoleDefinitionID: helpdesk, DirectoryScopeID: "/"}}
		graph.roleDefinitions = nil
		result, rec := collectPeople(t, graph, fakeARMClient(), componentsdk.LevelAudit)
		assertRows(t, result.Entra.RoleAssignments,
			`{"role_name":null,"role_id":"`+helpdesk+`","privileged":null,"principal_name":"ada@contoso.com","principal_id":"u1","principal_type":"user","scope":"/"}`)
		assertGap(t, rec, entraPath, "/role_assignments", componentsdk.CodeNotRead)
	})
}

func TestPeopleListsTakeTheGapOfTheReadThatFailed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breaks  func(*fakeGraph)
		absent  []string
		partial []string
	}{
		{"users", func(g *fakeGraph) { g.usersErr, g.roleAssignments = forbidden("graph"), nil }, []string{"/directory_users"}, []string{"/eligible_role_assignments"}},
		{"assignments", func(g *fakeGraph) { g.roleAssignmentsErr = forbidden("graph") }, []string{"/role_assignments"}, nil},
		{"definitions", func(g *fakeGraph) { g.roleDefinitionsErr = forbidden("graph") }, []string{"/role_assignments", "/eligible_role_assignments"}, nil},
		{"schedules", func(g *fakeGraph) { g.roleSchedulesErr = forbidden("graph") }, []string{"/eligible_role_assignments"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := fakeGraphClient()
			tc.breaks(graph)
			result, rec := collectPeople(t, graph, fakeARMClient(), componentsdk.LevelAudit)
			present := map[string]bool{
				"/directory_users":           result.Entra.DirectoryUsers != nil,
				"/role_assignments":          result.Entra.RoleAssignments != nil,
				"/eligible_role_assignments": result.Entra.EligibleRoleAssignments != nil,
			}
			for pointer, ok := range present {
				if absent := slices.Contains(tc.absent, pointer); ok == absent {
					t.Errorf("%s present is %v", pointer, ok)
				}
				if slices.Contains(tc.absent, pointer) || slices.Contains(tc.partial, pointer) {
					assertGap(t, rec, entraPath, pointer, componentsdk.CodePermissionDenied)
				} else {
					assertNoGap(t, rec, entraPath, pointer)
				}
			}
		})
	}
}

func azureAssignment(roleID, principalID, principalType, scope string) microsoft.ARMRoleAssignment {
	return microsoft.ARMRoleAssignment{Properties: microsoft.ARMRoleAssignmentProperties{
		RoleDefinitionID: "/subscriptions/" + kitSubscriptionID + "/providers/Microsoft.Authorization/roleDefinitions/" + roleID,
		PrincipalID:      principalID, PrincipalType: principalType, Scope: scope,
	}}
}

func TestAzureRoleNames(t *testing.T) {
	subscription := "/subscriptions/" + kitSubscriptionID
	assignments := []microsoft.ARMRoleAssignment{
		azureAssignment(azureReaderRoleDefinitionID, "sp1", "ServicePrincipal", subscription),
		azureAssignment(azureOwnerRoleDefinitionID, "u1", "User", subscription),
		azureAssignment(strings.ToUpper(azureOwnerRoleDefinitionID), "g1", "Group", "/providers/Microsoft.Management/managementGroups/root"),
		azureAssignment(azureReaderRoleDefinitionID, "mi1", "ServicePrincipal", subscription+"/resourceGroups/app"),
	}
	owner := `{"role_name":"Owner","role_id":"` + azureOwnerRoleDefinitionID + `",`
	reader := `{"role_name":"Reader","role_id":"` + azureReaderRoleDefinitionID + `",`
	pointer := "/accounts/0/role_assignments"

	t.Run("read", func(t *testing.T) {
		arm := fakeARMClient()
		arm.roleAssignments[kitSubscriptionID] = assignments
		result, rec := collectPeople(t, fakeGraphClient(), arm, componentsdk.LevelAudit)
		assertRows(t, result.Azure.Accounts[0].RoleAssignments,
			owner+`"principal_name":"ada@contoso.com","principal_id":"u1","principal_type":"user","scope":"`+subscription+`"}`,
			owner+`"principal_name":null,"principal_id":"g1","principal_type":"group","scope":"/providers/Microsoft.Management/managementGroups/root"}`,
			reader+`"principal_name":"Payroll","principal_id":"sp1","principal_type":"service_principal","scope":"`+subscription+`"}`,
			reader+`"principal_name":null,"principal_id":"mi1","principal_type":"service_principal","scope":"`+subscription+`/resourceGroups/app"}`,
		)
		assertNoGap(t, rec, azurePath, pointer)
		if want := []string{azureReaderRoleDefinitionID, azureOwnerRoleDefinitionID}; !slices.Equal(arm.roleDefinitionReads, want) {
			t.Fatalf("read roles %v, want each once: %v", arm.roleDefinitionReads, want)
		}
	})
	t.Run("none assigned", func(t *testing.T) {
		arm := fakeARMClient()
		arm.roleAssignments[kitSubscriptionID] = nil
		result, rec := collectPeople(t, fakeGraphClient(), arm, componentsdk.LevelAudit)
		if rows := result.Azure.Accounts[0].RoleAssignments; rows == nil || len(rows) != 0 {
			t.Fatalf("expected an empty list, got %#v", rows)
		}
		assertNoGap(t, rec, azurePath, pointer)
	})
	t.Run("one role denied", func(t *testing.T) {
		arm := fakeARMClient()
		arm.roleAssignments[kitSubscriptionID] = append(slices.Clone(assignments), azureAssignment(testCustomRoleID, "u2", "User", subscription))
		arm.roleDefinitionErrs = map[string]error{testCustomRoleID: forbidden("arm")}
		result, rec := collectPeople(t, fakeGraphClient(), arm, componentsdk.LevelAudit)
		rows := result.Azure.Accounts[0].RoleAssignments
		if last := rows[len(rows)-1]; len(rows) != 5 || last.RoleName != nil || last.RoleID != testCustomRoleID || *last.PrincipalName != "grace@contoso.com" {
			t.Fatalf("expected the unread role last with a null name, got %#v", rows)
		}
		assertGap(t, rec, azurePath, pointer, componentsdk.CodePermissionDenied)
		if len(result.Azure.Diagnostics.Warnings) == 0 {
			t.Fatal("expected a warning for the role that could not be read")
		}
	})
	t.Run("users denied", func(t *testing.T) {
		graph, arm := fakeGraphClient(), fakeARMClient()
		graph.usersErr = forbidden("graph")
		graph.roleAssignments = nil
		arm.roleAssignments[kitSubscriptionID] = assignments
		result, rec := collectPeople(t, graph, arm, componentsdk.LevelAudit)
		if rows := result.Azure.Accounts[0].RoleAssignments; len(rows) != 4 {
			t.Fatalf("expected the assignments without the user's name, got %#v", rows)
		}
		assertGap(t, rec, azurePath, pointer, componentsdk.CodePermissionDenied)
	})
	t.Run("assignments denied", func(t *testing.T) {
		arm := fakeARMClient()
		arm.roleAssignmentErrs = map[string]error{kitSubscriptionID: forbidden("arm")}
		result, rec := collectPeople(t, fakeGraphClient(), arm, componentsdk.LevelAudit)
		if result.Azure.Accounts[0].RoleAssignments != nil {
			t.Fatal("expected no role assignment list")
		}
		assertGap(t, rec, azurePath, pointer, componentsdk.CodePermissionDenied)
	})
}

// A role is read once for a run, whatever number of subscriptions assign it.
func TestAzureRoleReadOnceAcrossSubscriptions(t *testing.T) {
	const second = "cccccccc-1111-2222-3333-dddddddddddd"
	arm := fakeARMClient()
	names := azureRoleNames{}
	c := &Collector{arm: arm, gaps: newGapLog(&componentsdk.Recorder{})}
	for i, id := range []string{kitSubscriptionID, second} {
		assignments := []microsoft.ARMRoleAssignment{azureAssignment(azureOwnerRoleDefinitionID, "u1", "User", "/subscriptions/"+id)}
		rows := c.azureRoleRows(context.Background(), subscriptionScope{index: i, id: id, name: id}, assignments, names, directoryPrincipals{}, &Diagnostics{})
		if len(rows) != 1 || rows[0].RoleName == nil || *rows[0].RoleName != "Owner" {
			t.Fatalf("subscription %d: got %#v", i, rows)
		}
	}
	if len(arm.roleDefinitionReads) != 1 {
		t.Fatalf("read roles %v, want one read", arm.roleDefinitionReads)
	}
}

func TestListPartlyKeepsTheFirstReason(t *testing.T) {
	rec := &componentsdk.Recorder{}
	log := newGapLog(rec)
	log.listPartly(entraPath, 0, vendorError("none"), "/directory_users")
	log.listPartly(entraPath, 3, nil, "/directory_users")
	log.listPartly(entraPath, 2, vendorError("report empty"), "/directory_users")
	log.listPartly(entraPath, 1, failed(errors.New("later")), "/directory_users")
	gap := assertGap(t, rec, entraPath, "/directory_users", componentsdk.CodeVendorError)
	if len(rec.Gaps()) != 1 || !strings.Contains(gap.Detail, "report empty") {
		t.Fatalf("expected one gap for the first reason, got %#v", rec.Gaps())
	}
}

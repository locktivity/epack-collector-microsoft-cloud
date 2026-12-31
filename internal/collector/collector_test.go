package collector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/locktivity/epack-collector-microsoft-cloud/internal/microsoft"
	"github.com/locktivity/epack/componentsdk"
)

type fakeGraph struct {
	org                  *microsoft.Organization
	users                []microsoft.User
	usersErr             error
	signInUsers          []microsoft.User
	registrations        []microsoft.UserRegistrationDetail
	regErr               error
	policies             []microsoft.ConditionalAccessPolicy
	policiesErr          error
	securityDefaults     *microsoft.IdentitySecurityDefaultsEnforcementPolicy
	securityDefErr       error
	roleAssignments      []microsoft.UnifiedRoleAssignment
	roleAssignmentsErr   error
	roleDefinitions      []microsoft.UnifiedRoleDefinition
	roleDefinitionsErr   error
	namedLocations       []microsoft.NamedLocation
	namedLocationsErr    error
	roleSchedules        []microsoft.UnifiedRoleEligibilitySchedule
	roleSchedulesErr     error
	servicePrincipals    []microsoft.ServicePrincipal
	servicePrincipalsErr error
	applications         []microsoft.Application
	applicationsErr      error
	secureScores         []microsoft.SecureScore
	secureScoresErr      error
	signIns              []microsoft.SignIn
	signInsErr           error
	directoryAudits      []microsoft.DirectoryAudit
	directoryAuditsErr   error
}

type fakeARM struct {
	subscriptions            map[string]*microsoft.Subscription
	subscriptionErrs         map[string]error
	resources                map[string][]microsoft.ARMResource
	resourceErrs             map[string]error
	secureScores             map[string]*microsoft.ARMSecureScore
	secureScoreErrs          map[string]error
	defenderAssessments      map[string][]microsoft.SecurityAssessment
	defenderAssessmentErrs   map[string]error
	roleAssignments          map[string][]microsoft.ARMRoleAssignment
	roleAssignmentErrs       map[string]error
	roleDefinitionErrs       map[string]error
	roleDefinitionReads      []string
	policyAssignments        map[string][]microsoft.PolicyAssignment
	policyAssignmentErrs     map[string]error
	policyStateSummaries     map[string]*microsoft.PolicyStateSummaryResult
	policyStateSummaryErrs   map[string]error
	storageAccounts          map[string][]microsoft.StorageAccount
	storageAccountErrs       map[string]error
	keyVaults                map[string][]microsoft.KeyVault
	keyVaultErrs             map[string]error
	sqlServers               map[string][]microsoft.SQLServer
	sqlServerErrs            map[string]error
	sqlDatabases             map[string][]microsoft.SQLDatabase
	sqlDatabaseErrs          map[string]error
	sqlTDE                   map[string]*microsoft.SQLTransparentDataEncryption
	sqlTDEErrs               map[string]error
	virtualMachines          map[string][]microsoft.VirtualMachine
	virtualMachineErrs       map[string]error
	publicIPs                map[string][]microsoft.PublicIPAddress
	publicIPErrs             map[string]error
	networkSecurityGroups    map[string][]microsoft.NetworkSecurityGroup
	networkSecurityGroupErrs map[string]error
	diagnosticSettings       map[string][]microsoft.DiagnosticSetting
	diagnosticSettingErrs    map[string]error
	recoveryVaults           map[string][]microsoft.RecoveryServicesVault
	recoveryVaultErrs        map[string]error
	recoveryVaultReadErrs    map[string]error
	backupProtectedItems     map[string][]microsoft.BackupProtectedItem
	backupProtectedItemErrs  map[string]error
	backupPolicies           map[string][]microsoft.BackupPolicy
	backupPolicyErrs         map[string]error
	backupJobs               map[string][]microsoft.BackupJob
	backupJobErrs            map[string]error
}

func fakeGraphClient() *fakeGraph {
	enabled := true
	disabled := false
	return &fakeGraph{
		org: &microsoft.Organization{
			ID: "72f988bf-86f1-41af-91ab-2d7cd011db47",
			VerifiedDomains: []microsoft.VerifiedDomain{
				{Name: "contoso.onmicrosoft.com", IsInitial: true},
				{Name: "contoso.com", IsDefault: true},
			},
		},
		users: []microsoft.User{
			{ID: "u1", AccountEnabled: &enabled, UserType: "Member", UserPrincipalName: "ada@contoso.com"},
			{ID: "u2", AccountEnabled: &enabled, UserType: "Member", UserPrincipalName: "grace@contoso.com"},
			{ID: "u3", AccountEnabled: &enabled, UserType: "Guest", UserPrincipalName: "guest_example.com#EXT#@contoso.onmicrosoft.com"},
			{ID: "u4", AccountEnabled: &disabled, UserType: "Member", UserPrincipalName: "alan@contoso.com"},
		},
		signInUsers: []microsoft.User{
			{ID: "u1", AccountEnabled: &enabled, UserType: "Member", SignInActivity: &microsoft.SignInActivity{LastSuccessfulSignInDateTime: "2026-05-20T00:00:00Z"}},
			{ID: "u2", AccountEnabled: &enabled, UserType: "Member", SignInActivity: &microsoft.SignInActivity{LastSuccessfulSignInDateTime: "2026-01-01T00:00:00Z"}},
			{ID: "u3", AccountEnabled: &enabled, UserType: "Guest", SignInActivity: &microsoft.SignInActivity{LastSuccessfulSignInDateTime: "2026-01-01T00:00:00Z"}},
			{ID: "u4", AccountEnabled: &disabled, UserType: "Member", SignInActivity: &microsoft.SignInActivity{LastSuccessfulSignInDateTime: "2026-01-01T00:00:00Z"}},
		},
		registrations: []microsoft.UserRegistrationDetail{
			{ID: "u1", IsMFARegistered: true, IsSSPRRegistered: true, MethodsRegistered: []string{"fido2SecurityKey"}},
			{ID: "u2", IsMFARegistered: false, MethodsRegistered: []string{"sms"}},
			{ID: "u3", IsMFARegistered: true, MethodsRegistered: []string{"mobilePhone"}},
		},
		policies: []microsoft.ConditionalAccessPolicy{
			mfaAllUsersPolicy("mfa-all-users"),
		},
		securityDefaults: &microsoft.IdentitySecurityDefaultsEnforcementPolicy{IsEnabled: false},
		roleAssignments: []microsoft.UnifiedRoleAssignment{
			{ID: "ra1", PrincipalID: "u1", RoleDefinitionID: globalAdministratorTemplateID, DirectoryScopeID: "/", Principal: fakeUserPrincipal("u1", "ada@contoso.com")},
			{ID: "ra2", PrincipalID: "u2", RoleDefinitionID: "194ae4cb-b126-40b2-bd5b-6091b380977d", DirectoryScopeID: "/", Principal: fakeUserPrincipal("u2", "grace@contoso.com")},
			{ID: "ra3", PrincipalID: "u3", RoleDefinitionID: "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", DirectoryScopeID: "/", Principal: fakeUserPrincipal("u3", "guest_example.com#EXT#@contoso.onmicrosoft.com")},
			{ID: "ra4", PrincipalID: "u1", RoleDefinitionID: "not-privileged", DirectoryScopeID: "/administrativeUnits/au1", Principal: fakeUserPrincipal("u1", "ada@contoso.com")},
		},
		roleDefinitions: testRoleDefinitions(),
		roleSchedules: []microsoft.UnifiedRoleEligibilitySchedule{
			{ID: "rs1", PrincipalID: "u2", RoleDefinitionID: "194ae4cb-b126-40b2-bd5b-6091b380977d", DirectoryScopeID: "/", RoleDefinition: &microsoft.UnifiedRoleDefinition{TemplateID: "194ae4cb-b126-40b2-bd5b-6091b380977d"}},
			{ID: "rs2", PrincipalID: "u1", RoleDefinitionID: "not-privileged", DirectoryScopeID: "/", RoleDefinition: &microsoft.UnifiedRoleDefinition{TemplateID: "not-privileged"}},
		},
		servicePrincipals: []microsoft.ServicePrincipal{
			{
				ID: "sp1", AppID: kitClientAppID1, DisplayName: "Payroll", AccountEnabled: &enabled, AppRoleAssignmentRequired: &enabled, PreferredSingleSignOnMode: "saml", ServicePrincipalType: "Application",
				PasswordCredentials: []microsoft.PasswordCredential{{KeyID: "sp-p1", StartDateTime: "2025-05-01T00:00:00Z", EndDateTime: "2026-06-01T00:00:00Z"}},
				KeyCredentials:      []microsoft.KeyCredential{},
			},
			{
				ID: "sp2", AppID: kitClientAppID2, DisplayName: "Backup agent", AccountEnabled: &enabled, AppRoleAssignmentRequired: &disabled, PreferredSingleSignOnMode: "oidc", ServicePrincipalType: "Application",
				PasswordCredentials: []microsoft.PasswordCredential{},
				KeyCredentials:      []microsoft.KeyCredential{{KeyID: "sp-k1", StartDateTime: "2025-05-01T00:00:00Z", EndDateTime: "2026-05-01T00:00:00Z"}},
			},
			{
				ID: "sp3", AppID: kitClientAppID3, DisplayName: "sp3", AccountEnabled: &disabled, AppRoleAssignmentRequired: &enabled, PreferredSingleSignOnMode: "saml", ServicePrincipalType: "Application",
				PasswordCredentials: []microsoft.PasswordCredential{}, KeyCredentials: []microsoft.KeyCredential{},
			},
		},
		applications: []microsoft.Application{
			{
				ID:                  "app1",
				AppID:               kitClientAppID1,
				PasswordCredentials: []microsoft.PasswordCredential{{KeyID: "app-p1", StartDateTime: "2025-05-01T00:00:00Z", EndDateTime: "2026-06-10T00:00:00Z"}},
				KeyCredentials:      []microsoft.KeyCredential{{KeyID: "app-k1", StartDateTime: "2025-05-01T00:00:00Z", EndDateTime: "2026-05-01T00:00:00Z"}},
			},
			{
				ID:                  "app2",
				AppID:               kitClientAppID2,
				PasswordCredentials: []microsoft.PasswordCredential{},
				KeyCredentials:      []microsoft.KeyCredential{{KeyID: "app-k2", StartDateTime: "2026-01-01T00:00:00Z", EndDateTime: "2027-06-01T00:00:00Z"}},
			},
		},
		secureScores: []microsoft.SecureScore{{CurrentScore: 74, MaxScore: 100}},
		signIns: []microsoft.SignIn{
			{
				ID:                      "signin-success",
				UserID:                  "u1",
				AppID:                   "app1",
				ConditionalAccessStatus: "success",
				ClientAppUsed:           "Browser",
				RiskLevelAggregated:     "none",
				RiskLevelDuringSignIn:   "none",
				AppliedConditionalAccessPolicies: []microsoft.AppliedConditionalAccessPolicy{
					{ID: "policy-1", Result: "success"},
					{ID: "policy-2", Result: "reportOnlyFailure"},
				},
			},
			{
				ID:                      "signin-failure-password",
				UserID:                  "u2",
				AppID:                   "app2",
				Status:                  microsoft.SignInStatus{ErrorCode: 50126, Reason: "Invalid username or password"},
				ConditionalAccessStatus: "failure",
				ClientAppUsed:           "Browser",
				RiskLevelAggregated:     "high",
				RiskLevelDuringSignIn:   "none",
				AppliedConditionalAccessPolicies: []microsoft.AppliedConditionalAccessPolicy{
					{ID: "policy-1", Result: "failure"},
				},
			},
			{
				ID:                               "signin-failure-legacy",
				UserID:                           "u3",
				AppID:                            "app2",
				Status:                           microsoft.SignInStatus{ErrorCode: 50053, Reason: "Account is locked"},
				ConditionalAccessStatus:          "notApplied",
				ClientAppUsed:                    "IMAP",
				RiskLevelAggregated:              "none",
				RiskLevelDuringSignIn:            "medium",
				AppliedConditionalAccessPolicies: []microsoft.AppliedConditionalAccessPolicy{},
			},
			{
				ID:                      "signin-success-mobile",
				UserID:                  "u1",
				AppID:                   "app1",
				ConditionalAccessStatus: "success",
				ClientAppUsed:           "Mobile Apps and Desktop clients",
				RiskLevelAggregated:     "none",
				RiskLevelDuringSignIn:   "none",
				AppliedConditionalAccessPolicies: []microsoft.AppliedConditionalAccessPolicy{
					{ID: "policy-3", Result: "notApplied"},
				},
			},
		},
		directoryAudits: []microsoft.DirectoryAudit{
			{
				ID:              "audit-user-add",
				Category:        "UserManagement",
				LoggedByService: "Core Directory",
				OperationType:   "Add",
				Result:          "success",
				TargetResources: []microsoft.AuditTargetResource{{Type: "User"}},
			},
			{
				ID:              "audit-app-update",
				Category:        "ApplicationManagement",
				LoggedByService: "Core Directory",
				OperationType:   "Update",
				Result:          "failure",
				TargetResources: []microsoft.AuditTargetResource{{Type: "App"}},
			},
			{
				ID:              "audit-role-assign",
				Category:        "RoleManagement",
				LoggedByService: "Core Directory",
				OperationType:   "Assign",
				Result:          "success",
				TargetResources: []microsoft.AuditTargetResource{{Type: "Role"}},
			},
			{
				ID:              "audit-policy-delete",
				Category:        "Policy",
				LoggedByService: "Core Directory",
				OperationType:   "Delete",
				Result:          "timeout",
				TargetResources: []microsoft.AuditTargetResource{{Type: "Policy"}},
			},
			{
				ID:              "audit-group-update",
				Category:        "GroupManagement",
				LoggedByService: "Core Directory",
				OperationType:   "Update",
				Result:          "success",
				TargetResources: []microsoft.AuditTargetResource{{Type: "Group"}},
			},
			{
				ID:              "audit-pim",
				Category:        "RoleManagement",
				LoggedByService: "Privileged Identity Management",
				OperationType:   "Update",
				Result:          "success",
			},
		},
	}
}

func fakeARMClient() *fakeARM {
	subscriptionID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	serverID := "/subscriptions/" + subscriptionID + "/resourceGroups/data/providers/Microsoft.Sql/servers/sql-a"
	dbProtectedID := serverID + "/databases/appdb"
	dbUnprotectedID := serverID + "/databases/logdb"
	vmProtectedID := "/subscriptions/" + subscriptionID + "/resourceGroups/compute/providers/Microsoft.Compute/virtualMachines/vm-a"
	vmUnprotectedID := "/subscriptions/" + subscriptionID + "/resourceGroups/compute/providers/Microsoft.Compute/virtualMachines/vm-b"
	nicID := "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/networkInterfaces/nic-a"
	nicBID := "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/networkInterfaces/nic-b"
	vaultEnabledID := "/subscriptions/" + subscriptionID + "/resourceGroups/backup/providers/Microsoft.RecoveryServices/vaults/vault-a"
	vaultDisabledID := "/subscriptions/" + subscriptionID + "/resourceGroups/backup/providers/Microsoft.RecoveryServices/vaults/vault-b"
	trueValue := true
	falseValue := false
	enabledDiagnosticSetting := func() microsoft.DiagnosticSetting {
		return microsoft.DiagnosticSetting{
			Properties: microsoft.DiagnosticSettingProperties{
				WorkspaceID: "/subscriptions/" + subscriptionID + "/resourceGroups/monitor/providers/Microsoft.OperationalInsights/workspaces/law-a",
				Logs:        []microsoft.DiagnosticLogSetting{{Category: "Administrative", Enabled: true}},
			},
		}
	}
	return &fakeARM{
		subscriptions: map[string]*microsoft.Subscription{
			subscriptionID: {SubscriptionID: subscriptionID, State: "Enabled"},
		},
		subscriptionErrs: map[string]error{},
		resources: map[string][]microsoft.ARMResource{
			subscriptionID: {
				{
					ID:       "/subscriptions/" + subscriptionID + "/resourceGroups/data/providers/Microsoft.Storage/storageAccounts/storagea",
					Name:     "storagea",
					Type:     "Microsoft.Storage/storageAccounts",
					Location: "eastus",
					Tags:     map[string]string{"owner": "platform", "environment": "prod"},
				},
				{
					ID:       "/subscriptions/" + subscriptionID + "/resourceGroups/security/providers/Microsoft.KeyVault/vaults/kv-a",
					Name:     "kv-a",
					Type:     "Microsoft.KeyVault/vaults",
					Location: "eastus",
					Tags:     map[string]string{"Owner": "security", "env": "production"},
				},
				{
					ID:       vmProtectedID,
					Name:     "vm-a",
					Type:     "Microsoft.Compute/virtualMachines",
					Location: "westus",
					Tags:     map[string]string{"environment": "dev"},
				},
				{
					ID:       serverID,
					Name:     "sql-a",
					Type:     "Microsoft.Sql/servers",
					Location: "eastus",
					Tags:     map[string]string{"contact": "dba"},
				},
				{
					ID:       "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/networkSecurityGroups/nsg-a",
					Name:     "nsg-a",
					Type:     "Microsoft.Network/networkSecurityGroups",
					Location: "westus",
				},
				{
					ID:       "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/publicIPAddresses/pip-a",
					Name:     "pip-a",
					Type:     "Microsoft.Network/publicIPAddresses",
					Location: "westus",
					Tags:     map[string]string{"managed-by": "netops", "stage": "prod"},
				},
				{
					ID:       vaultEnabledID,
					Name:     "vault-a",
					Type:     "Microsoft.RecoveryServices/vaults",
					Location: "eastus",
					Tags:     map[string]string{"Business Owner": "ops", "Environment": "prod"},
				},
			},
		},
		resourceErrs: map[string]error{},
		secureScores: map[string]*microsoft.ARMSecureScore{
			subscriptionID: {
				Name: "ascScore",
				Properties: microsoft.ARMSecureScoreProperties{
					Score: microsoft.ARMScore{Current: 42, Max: 60, Percentage: 0.7},
				},
			},
		},
		secureScoreErrs: map[string]error{},
		defenderAssessments: map[string][]microsoft.SecurityAssessment{
			subscriptionID: {
				{Name: "vm-vulnerability-a", Properties: microsoft.SecurityAssessmentProperties{DisplayName: "Machines should have vulnerability findings resolved", Status: microsoft.SecurityAssessmentStatus{Code: "Unhealthy"}}},
				{Name: "vm-vulnerability-b", Properties: microsoft.SecurityAssessmentProperties{DisplayName: "Machines should have vulnerability findings resolved", Status: microsoft.SecurityAssessmentStatus{Code: "Healthy"}}},
				{Name: "sql-baseline", Properties: microsoft.SecurityAssessmentProperties{DisplayName: "SQL servers should have an Azure Active Directory administrator provisioned", Status: microsoft.SecurityAssessmentStatus{Code: "Unhealthy"}}},
			},
		},
		defenderAssessmentErrs: map[string]error{},
		// u1 is an Owner, u2 a Reader, and u3, a guest, a Contributor. u4 is
		// disabled and u9 is not in the user list, so neither is a member.
		roleAssignments: map[string][]microsoft.ARMRoleAssignment{
			subscriptionID: {
				fakeRoleAssignment("owner-user", subscriptionID, azureOwnerRoleDefinitionID, "User", "u1"),
				fakeRoleAssignment("owner-sp", subscriptionID, azureOwnerRoleDefinitionID, "ServicePrincipal", "sp1"),
				fakeRoleAssignment("reader-sp", subscriptionID, azureReaderRoleDefinitionID, "ServicePrincipal", "sp2"),
				fakeRoleAssignment("reader-user", subscriptionID, azureReaderRoleDefinitionID, "User", "u2"),
				fakeRoleAssignment("contributor-guest", subscriptionID, azureContributorRoleDefinitionID, "User", "u3"),
				fakeRoleAssignment("reader-disabled", subscriptionID, azureReaderRoleDefinitionID, "User", "u4"),
				fakeRoleAssignment("access-admin-deleted", subscriptionID, azureUserAccessAdministratorRoleDefinitionID, "User", "u9"),
			},
		},
		roleAssignmentErrs: map[string]error{},
		policyAssignments: map[string][]microsoft.PolicyAssignment{
			subscriptionID: {
				{ID: "/subscriptions/" + subscriptionID + "/providers/Microsoft.Authorization/policyAssignments/security-baseline", Name: "security-baseline"},
				{ID: "/subscriptions/" + subscriptionID + "/providers/Microsoft.Authorization/policyAssignments/tagging", Name: "tagging"},
			},
		},
		policyAssignmentErrs: map[string]error{},
		policyStateSummaries: map[string]*microsoft.PolicyStateSummaryResult{
			subscriptionID: {
				Value: []microsoft.PolicyStateSummary{
					{
						Results: microsoft.PolicyStateSummaryResults{
							NonCompliantResources: 2,
							ResourceDetails: []microsoft.ComplianceDetail{
								{ComplianceState: "compliant", Count: 6},
								{ComplianceState: "noncompliant", Count: 2},
							},
						},
					},
				},
			},
		},
		policyStateSummaryErrs: map[string]error{},
		storageAccounts: map[string][]microsoft.StorageAccount{
			subscriptionID: {
				{
					ID:   "/subscriptions/" + subscriptionID + "/resourceGroups/data/providers/Microsoft.Storage/storageAccounts/storagea",
					Name: "storagea",
					Properties: microsoft.StorageAccountProperties{
						SupportsHTTPSTrafficOnly: &trueValue,
						MinimumTLSVersion:        "TLS1_2",
						Encryption:               microsoft.StorageEncryption{KeySource: "Microsoft.Keyvault", RequireInfrastructureEncryption: &trueValue},
						AllowBlobPublicAccess:    &falseValue,
						PublicNetworkAccess:      "Disabled",
					},
				},
				{
					ID:   "/subscriptions/" + subscriptionID + "/resourceGroups/data/providers/Microsoft.Storage/storageAccounts/storageb",
					Name: "storageb",
					Properties: microsoft.StorageAccountProperties{
						SupportsHTTPSTrafficOnly: &falseValue,
						MinimumTLSVersion:        "TLS1_0",
						Encryption:               microsoft.StorageEncryption{KeySource: "Microsoft.Storage", RequireInfrastructureEncryption: &falseValue},
						AllowBlobPublicAccess:    &trueValue,
						PublicNetworkAccess:      "Enabled",
						NetworkACLs:              &microsoft.StorageNetworkACLs{DefaultAction: "Allow"},
					},
				},
			},
		},
		storageAccountErrs: map[string]error{},
		keyVaults: map[string][]microsoft.KeyVault{
			subscriptionID: {
				{ID: "/subscriptions/" + subscriptionID + "/resourceGroups/security/providers/Microsoft.KeyVault/vaults/kv-a", Name: "kv-a", Properties: microsoft.KeyVaultProperties{EnablePurgeProtection: &trueValue, EnableRBACAuthorization: &trueValue}},
				{ID: "/subscriptions/" + subscriptionID + "/resourceGroups/security/providers/Microsoft.KeyVault/vaults/kv-b", Name: "kv-b", Properties: microsoft.KeyVaultProperties{EnablePurgeProtection: &falseValue, EnableRBACAuthorization: &falseValue}},
			},
		},
		keyVaultErrs: map[string]error{},
		sqlServers: map[string][]microsoft.SQLServer{
			subscriptionID: {
				{ID: serverID, Name: "sql-a", Properties: microsoft.SQLServerProperties{MinimalTLSVersion: "1.2", PublicNetworkAccess: "Disabled"}},
			},
		},
		sqlServerErrs: map[string]error{},
		sqlDatabases: map[string][]microsoft.SQLDatabase{
			serverID: {
				{ID: dbProtectedID, Name: "appdb"},
				{ID: dbUnprotectedID, Name: "logdb"},
				{ID: serverID + "/databases/master", Name: "master"},
			},
		},
		sqlDatabaseErrs: map[string]error{},
		sqlTDE: map[string]*microsoft.SQLTransparentDataEncryption{
			dbProtectedID:   {Name: "current", Properties: microsoft.SQLTransparentDataEncryptionProperties{State: "Enabled"}},
			dbUnprotectedID: {Name: "current", Properties: microsoft.SQLTransparentDataEncryptionProperties{State: "Disabled"}},
		},
		sqlTDEErrs: map[string]error{},
		virtualMachines: map[string][]microsoft.VirtualMachine{
			subscriptionID: {
				{
					ID:   vmProtectedID,
					Name: "vm-a",
					Properties: microsoft.VirtualMachineProperties{
						StorageProfile: microsoft.VirtualMachineStorageProfile{
							OSDisk: microsoft.VirtualMachineDisk{ManagedDisk: &microsoft.ManagedDiskReference{ID: vmProtectedID + "/disks/os"}},
						},
						NetworkProfile: microsoft.VirtualMachineNetworkProfile{
							NetworkInterfaces: []microsoft.NetworkInterfaceReference{{ID: nicID}},
						},
					},
				},
				{
					ID:   vmUnprotectedID,
					Name: "vm-b",
					Properties: microsoft.VirtualMachineProperties{
						StorageProfile: microsoft.VirtualMachineStorageProfile{
							OSDisk: microsoft.VirtualMachineDisk{VHD: &microsoft.VirtualHardDisk{URI: "https://storageb.blob.core.windows.net/vhds/vm-b-os.vhd"}},
						},
						NetworkProfile: microsoft.VirtualMachineNetworkProfile{
							NetworkInterfaces: []microsoft.NetworkInterfaceReference{{ID: nicBID}},
						},
					},
				},
			},
		},
		virtualMachineErrs: map[string]error{},
		publicIPs: map[string][]microsoft.PublicIPAddress{
			subscriptionID: {
				{ID: "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/publicIPAddresses/pip-a", Name: "pip-a", Properties: microsoft.PublicIPAddressProperties{IPConfiguration: &microsoft.SubResource{ID: nicID + "/ipConfigurations/ipconfig1"}}},
			},
		},
		publicIPErrs: map[string]error{},
		networkSecurityGroups: map[string][]microsoft.NetworkSecurityGroup{
			subscriptionID: {
				{
					ID:   "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/networkSecurityGroups/nsg-a",
					Name: "nsg-a",
					Properties: microsoft.NetworkSecurityGroupProperties{
						SecurityRules: []microsoft.SecurityRule{
							{
								Name: "allow-ssh-world",
								Properties: microsoft.SecurityRuleProperties{
									Access:               "Allow",
									Direction:            "Inbound",
									Protocol:             "Tcp",
									SourceAddressPrefix:  "*",
									DestinationPortRange: "22",
								},
							},
						},
					},
				},
				{
					ID:   "/subscriptions/" + subscriptionID + "/resourceGroups/network/providers/Microsoft.Network/networkSecurityGroups/nsg-b",
					Name: "nsg-b",
					Properties: microsoft.NetworkSecurityGroupProperties{
						SecurityRules: []microsoft.SecurityRule{
							{
								Name: "allow-rdp-private",
								Properties: microsoft.SecurityRuleProperties{
									Access:               "Allow",
									Direction:            "Inbound",
									Protocol:             "Tcp",
									SourceAddressPrefix:  "10.0.0.0/8",
									DestinationPortRange: "3389",
								},
							},
						},
					},
				},
			},
		},
		networkSecurityGroupErrs: map[string]error{},
		diagnosticSettings: map[string][]microsoft.DiagnosticSetting{
			"/subscriptions/" + subscriptionID: {enabledDiagnosticSetting()},
			"/subscriptions/" + subscriptionID + "/resourceGroups/data/providers/Microsoft.Storage/storageAccounts/storagea": {enabledDiagnosticSetting()},
			"/subscriptions/" + subscriptionID + "/resourceGroups/security/providers/Microsoft.KeyVault/vaults/kv-a":         {enabledDiagnosticSetting()},
			serverID + "/databases/master": {enabledDiagnosticSetting()},
			dbProtectedID:                  {enabledDiagnosticSetting()},
			vmProtectedID:                  {enabledDiagnosticSetting()},
		},
		diagnosticSettingErrs: map[string]error{},
		recoveryVaults: map[string][]microsoft.RecoveryServicesVault{
			subscriptionID: {
				{
					ID:   vaultEnabledID,
					Name: "vault-a",
					Properties: microsoft.RecoveryServicesVaultProperties{
						SecuritySettings: microsoft.VaultSecuritySettings{
							SoftDeleteSettings:   microsoft.VaultSoftDeleteSettings{SoftDeleteState: "Enabled"},
							ImmutabilitySettings: microsoft.VaultImmutabilitySettings{State: "Locked"},
						},
					},
				},
				{
					ID:   vaultDisabledID,
					Name: "vault-b",
					Properties: microsoft.RecoveryServicesVaultProperties{
						SecuritySettings: microsoft.VaultSecuritySettings{
							SoftDeleteSettings:   microsoft.VaultSoftDeleteSettings{SoftDeleteState: "Disabled"},
							ImmutabilitySettings: microsoft.VaultImmutabilitySettings{State: "Disabled"},
						},
					},
				},
			},
		},
		recoveryVaultErrs: map[string]error{},
		backupProtectedItems: map[string][]microsoft.BackupProtectedItem{
			vaultEnabledID: {
				{ID: "protected-vm", Properties: microsoft.BackupProtectedItemProperties{BackupManagementType: "AzureIaasVM", SourceResourceID: vmProtectedID, PolicyID: "policy-30d", ProtectionState: "Protected"}},
				{ID: "protected-db", Properties: microsoft.BackupProtectedItemProperties{BackupManagementType: "AzureWorkload", SourceResourceID: dbProtectedID, PolicyID: "policy-90d", ProtectionState: "Protected"}},
			},
			vaultDisabledID: nil,
		},
		backupProtectedItemErrs: map[string]error{},
		backupPolicies: map[string][]microsoft.BackupPolicy{
			vaultEnabledID: {
				{
					ID: "policy-30d",
					Properties: map[string]any{
						"retentionPolicy": map[string]any{
							"dailySchedule": map[string]any{
								"retentionDuration": map[string]any{"count": float64(30), "durationType": "Days"},
							},
						},
					},
				},
				{
					ID: "policy-90d",
					Properties: map[string]any{
						"retentionPolicy": map[string]any{
							"weeklySchedule": map[string]any{
								"retentionDuration": map[string]any{"count": float64(13), "durationType": "Weeks"},
							},
						},
					},
				},
			},
			vaultDisabledID: nil,
		},
		backupPolicyErrs: map[string]error{},
		backupJobs: map[string][]microsoft.BackupJob{
			vaultEnabledID: {
				{ID: "job-success-recent", Properties: microsoft.BackupJobProperties{Operation: "Backup", Status: "Completed", StartTime: "2026-05-25T14:00:00Z", EndTime: "2026-05-25T14:12:09Z"}},
				{ID: "job-success-old", Properties: microsoft.BackupJobProperties{Operation: "Backup", Status: "Completed", StartTime: "2026-05-20T14:00:00Z", EndTime: "2026-05-20T14:12:09Z"}},
				{ID: "job-failed", Properties: microsoft.BackupJobProperties{Operation: "Backup", Status: "Failed", StartTime: "2026-05-24T14:12:09Z", EndTime: "2026-05-24T14:30:00Z"}},
			},
			vaultDisabledID: nil,
		},
		backupJobErrs: map[string]error{},
	}
}

func (f *fakeGraph) Organization(context.Context) (*microsoft.Organization, error) {
	return f.org, nil
}

func (f *fakeGraph) Users(context.Context) ([]microsoft.User, error) {
	return f.users, f.usersErr
}

func (f *fakeGraph) UsersWithSignInActivity(context.Context) ([]microsoft.User, error) {
	return f.signInUsers, nil
}

func (f *fakeGraph) UserRegistrationDetails(context.Context) ([]microsoft.UserRegistrationDetail, error) {
	return f.registrations, f.regErr
}

func (f *fakeGraph) ConditionalAccessPolicies(context.Context) ([]microsoft.ConditionalAccessPolicy, error) {
	return f.policies, f.policiesErr
}

func (f *fakeGraph) SecurityDefaults(context.Context) (*microsoft.IdentitySecurityDefaultsEnforcementPolicy, error) {
	return f.securityDefaults, f.securityDefErr
}

func (f *fakeGraph) RoleAssignments(context.Context) ([]microsoft.UnifiedRoleAssignment, error) {
	return f.roleAssignments, f.roleAssignmentsErr
}

func (f *fakeGraph) RoleDefinitions(context.Context) ([]microsoft.UnifiedRoleDefinition, error) {
	return f.roleDefinitions, f.roleDefinitionsErr
}

func (f *fakeGraph) NamedLocations(context.Context) ([]microsoft.NamedLocation, error) {
	return f.namedLocations, f.namedLocationsErr
}

func (f *fakeGraph) RoleEligibilitySchedules(context.Context) ([]microsoft.UnifiedRoleEligibilitySchedule, error) {
	return f.roleSchedules, f.roleSchedulesErr
}

func (f *fakeGraph) ServicePrincipals(context.Context) ([]microsoft.ServicePrincipal, error) {
	return f.servicePrincipals, f.servicePrincipalsErr
}

func (f *fakeGraph) Applications(context.Context) ([]microsoft.Application, error) {
	return f.applications, f.applicationsErr
}

func (f *fakeGraph) SecureScores(context.Context) ([]microsoft.SecureScore, error) {
	return f.secureScores, f.secureScoresErr
}

func (f *fakeGraph) SignIns(context.Context, time.Time) ([]microsoft.SignIn, error) {
	return f.signIns, f.signInsErr
}

func (f *fakeGraph) DirectoryAudits(context.Context, time.Time) ([]microsoft.DirectoryAudit, error) {
	return f.directoryAudits, f.directoryAuditsErr
}

func (f *fakeARM) Subscription(_ context.Context, subscriptionID string) (*microsoft.Subscription, error) {
	if err := f.subscriptionErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.subscriptions[subscriptionID], nil
}

func (f *fakeARM) Resources(_ context.Context, subscriptionID string) ([]microsoft.ARMResource, error) {
	if err := f.resourceErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.resources[subscriptionID], nil
}

func (f *fakeARM) DefenderSecureScore(_ context.Context, subscriptionID string) (*microsoft.ARMSecureScore, error) {
	if err := f.secureScoreErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.secureScores[subscriptionID], nil
}

func (f *fakeARM) DefenderAssessments(_ context.Context, subscriptionID string) ([]microsoft.SecurityAssessment, error) {
	if err := f.defenderAssessmentErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.defenderAssessments[subscriptionID], nil
}

func (f *fakeARM) RoleAssignments(_ context.Context, subscriptionID string) ([]microsoft.ARMRoleAssignment, error) {
	if err := f.roleAssignmentErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.roleAssignments[subscriptionID], nil
}

// fakeAzureRoles are the names of the Azure roles the fixtures assign.
var fakeAzureRoles = map[string]string{
	azureOwnerRoleDefinitionID:                   "Owner",
	azureContributorRoleDefinitionID:             "Contributor",
	azureReaderRoleDefinitionID:                  "Reader",
	azureUserAccessAdministratorRoleDefinitionID: "User Access Administrator",
	azureRBACAdministratorRoleDefinitionID:       "Role Based Access Control Administrator",
}

func (f *fakeARM) RoleDefinition(_ context.Context, _, roleID string) (*microsoft.ARMRoleDefinition, error) {
	f.roleDefinitionReads = append(f.roleDefinitionReads, roleID)
	if err := f.roleDefinitionErrs[roleID]; err != nil {
		return nil, err
	}
	return &microsoft.ARMRoleDefinition{Name: roleID, Properties: microsoft.ARMRoleDefinitionProperties{RoleName: fakeAzureRoles[roleID]}}, nil
}

func (f *fakeARM) PolicyAssignments(_ context.Context, subscriptionID string) ([]microsoft.PolicyAssignment, error) {
	if err := f.policyAssignmentErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.policyAssignments[subscriptionID], nil
}

func (f *fakeARM) PolicyStateSummary(_ context.Context, subscriptionID string) (*microsoft.PolicyStateSummaryResult, error) {
	if err := f.policyStateSummaryErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.policyStateSummaries[subscriptionID], nil
}

func (f *fakeARM) StorageAccounts(_ context.Context, subscriptionID string) ([]microsoft.StorageAccount, error) {
	if err := f.storageAccountErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.storageAccounts[subscriptionID], nil
}

func (f *fakeARM) KeyVaults(_ context.Context, subscriptionID string) ([]microsoft.KeyVault, error) {
	if err := f.keyVaultErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.keyVaults[subscriptionID], nil
}

func (f *fakeARM) SQLServers(_ context.Context, subscriptionID string) ([]microsoft.SQLServer, error) {
	if err := f.sqlServerErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.sqlServers[subscriptionID], nil
}

func (f *fakeARM) SQLDatabases(_ context.Context, serverID string) ([]microsoft.SQLDatabase, error) {
	if err := f.sqlDatabaseErrs[serverID]; err != nil {
		return nil, err
	}
	return f.sqlDatabases[serverID], nil
}

func (f *fakeARM) SQLTransparentDataEncryption(_ context.Context, databaseID string) (*microsoft.SQLTransparentDataEncryption, error) {
	if err := f.sqlTDEErrs[databaseID]; err != nil {
		return nil, err
	}
	return f.sqlTDE[databaseID], nil
}

func (f *fakeARM) VirtualMachines(_ context.Context, subscriptionID string) ([]microsoft.VirtualMachine, error) {
	if err := f.virtualMachineErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.virtualMachines[subscriptionID], nil
}

func (f *fakeARM) PublicIPAddresses(_ context.Context, subscriptionID string) ([]microsoft.PublicIPAddress, error) {
	if err := f.publicIPErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.publicIPs[subscriptionID], nil
}

func (f *fakeARM) NetworkSecurityGroups(_ context.Context, subscriptionID string) ([]microsoft.NetworkSecurityGroup, error) {
	if err := f.networkSecurityGroupErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return f.networkSecurityGroups[subscriptionID], nil
}

func (f *fakeARM) DiagnosticSettings(_ context.Context, resourceID string) ([]microsoft.DiagnosticSetting, error) {
	if err := f.diagnosticSettingErrs[resourceID]; err != nil {
		return nil, err
	}
	return f.diagnosticSettings[resourceID], nil
}

func (f *fakeARM) SubscriptionDiagnosticSettings(_ context.Context, subscriptionID string) ([]microsoft.DiagnosticSetting, error) {
	resourceID := "/subscriptions/" + subscriptionID
	if err := f.diagnosticSettingErrs[resourceID]; err != nil {
		return nil, err
	}
	return f.diagnosticSettings[resourceID], nil
}

// RecoveryServicesVaults lists the vaults without their properties, as
// Azure's vault list does; RecoveryServicesVault returns them.
func (f *fakeARM) RecoveryServicesVaults(_ context.Context, subscriptionID string) ([]microsoft.RecoveryServicesVault, error) {
	if err := f.recoveryVaultErrs[subscriptionID]; err != nil {
		return nil, err
	}
	return listedVaults(f.recoveryVaults[subscriptionID]), nil
}

func (f *fakeARM) RecoveryServicesVault(_ context.Context, vaultID string) (microsoft.RecoveryServicesVault, error) {
	if err := f.recoveryVaultReadErrs[vaultID]; err != nil {
		return microsoft.RecoveryServicesVault{}, err
	}
	for _, vaults := range f.recoveryVaults {
		for _, vault := range vaults {
			if vault.ID == vaultID {
				return vault, nil
			}
		}
	}
	return microsoft.RecoveryServicesVault{}, &microsoft.APIError{Service: "arm", StatusCode: http.StatusNotFound, Route: vaultID}
}

func listedVaults(vaults []microsoft.RecoveryServicesVault) []microsoft.RecoveryServicesVault {
	if vaults == nil {
		return nil
	}
	out := make([]microsoft.RecoveryServicesVault, len(vaults))
	for i, vault := range vaults {
		out[i] = microsoft.RecoveryServicesVault{ID: vault.ID, Name: vault.Name}
	}
	return out
}

func (f *fakeARM) BackupProtectedItems(_ context.Context, vaultID string) ([]microsoft.BackupProtectedItem, error) {
	if err := f.backupProtectedItemErrs[vaultID]; err != nil {
		return nil, err
	}
	return f.backupProtectedItems[vaultID], nil
}

func (f *fakeARM) BackupPolicies(_ context.Context, vaultID string) ([]microsoft.BackupPolicy, error) {
	if err := f.backupPolicyErrs[vaultID]; err != nil {
		return nil, err
	}
	return f.backupPolicies[vaultID], nil
}

func (f *fakeARM) BackupJobs(_ context.Context, vaultID, _ string) ([]microsoft.BackupJob, error) {
	if err := f.backupJobErrs[vaultID]; err != nil {
		return nil, err
	}
	return f.backupJobs[vaultID], nil
}

func TestCollectorScaffold(t *testing.T) {
	c, err := New(testConfig())
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Collect(context.Background(), componentsdk.LevelTrust)
	if err != nil {
		t.Fatal(err)
	}
	if result.Entra == nil {
		t.Fatal("expected detailed Entra artifact")
	}
	if result.Azure == nil || result.AzureCloudPosture == nil {
		t.Fatal("expected Azure artifacts in Slice C")
	}
}

// The tenant ID is written from the audit level. The domain the tenant
// publishes is written at every level.
func TestTenantIdentity(t *testing.T) {
	for _, tc := range []struct {
		level  componentsdk.Level
		tenant string
	}{
		{componentsdk.LevelTrust, ""},
		{componentsdk.LevelAudit, "72f988bf-86f1-41af-91ab-2d7cd011db47"},
	} {
		t.Run(string(tc.level), func(t *testing.T) {
			c, err := New(testConfig())
			if err != nil {
				t.Fatal(err)
			}
			result, err := c.Collect(context.Background(), tc.level)
			if err != nil {
				t.Fatal(err)
			}
			if result.Entra.TenantID != tc.tenant {
				t.Fatalf("tenant_id = %q, want %q", result.Entra.TenantID, tc.tenant)
			}
			if result.Entra.OrgDomain != "contoso.com" {
				t.Fatalf("unexpected org_domain: %s", result.Entra.OrgDomain)
			}
		})
	}
}

func TestEnabledMemberCount(t *testing.T) {
	artifact := collectTestArtifact(t, testConfig())
	assertPtrInt(t, "total count", artifact.Users.TotalCount, 4)
	assertPtrInt(t, "enabled member count", artifact.Users.EnabledMemberUsersCount, 2)
}

func TestMfaRegistrationReport(t *testing.T) {
	graph := fakeGraphClient()
	graph.regErr = &microsoft.APIError{StatusCode: http.StatusForbidden, Route: "/reports/authenticationMethods/userRegistrationDetails"}
	cfg := testConfig()
	cfg.GraphClient = graph

	artifact := collectTestArtifact(t, cfg)
	if artifact.Posture.MFACoverage != nil {
		t.Fatalf("expected null MFA coverage, got %v", *artifact.Posture.MFACoverage)
	}
	if len(artifact.Diagnostics.Warnings) != 1 {
		t.Fatalf("expected warning, got %v", artifact.Diagnostics.Warnings)
	}
}

func TestMfaRegistrationReportPremiumLicenseFailure(t *testing.T) {
	graph := fakeGraphClient()
	graph.regErr = &microsoft.APIError{
		StatusCode: http.StatusForbidden,
		Route:      "/reports/authenticationMethods/userRegistrationDetails",
		Code:       "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
		Message:    "The tenant does not have a Premium license.",
	}
	cfg := testConfig()
	cfg.GraphClient = graph

	artifact := collectTestArtifact(t, cfg)
	if artifact.Posture.MFACoverage != nil {
		t.Fatalf("expected null MFA coverage, got %v", *artifact.Posture.MFACoverage)
	}
	if got := artifact.Diagnostics.License.CapabilitiesUnavailable; len(got) != 1 || got[0] != "mfa_registration_report" {
		t.Fatalf("unexpected unavailable capabilities: %v", got)
	}
}

func TestMfaCoverage(t *testing.T) {
	artifact := collectTestArtifact(t, testConfig())
	if artifact.Posture.MFACoverage == nil {
		t.Fatal("expected MFA coverage")
	}
	if *artifact.Posture.MFACoverage != 50 {
		t.Fatalf("expected 50, got %d", *artifact.Posture.MFACoverage)
	}
	if artifact.Posture.MFAPhishingResistant == nil || *artifact.Posture.MFAPhishingResistant != 50 {
		t.Fatalf("unexpected phishing-resistant coverage: %#v", artifact.Posture.MFAPhishingResistant)
	}
	assertPtrInt(t, "denominator", artifact.Posture.DenominatorEnabledMemberUsers, 2)
}

func TestMfaCoverageMeasuresOnlyMembersTheReportLists(t *testing.T) {
	members := map[string]struct{}{"u1": {}, "u2": {}, "u5": {}, "u6": {}}
	report := []microsoft.UserRegistrationDetail{
		{ID: "u1", IsMFARegistered: true, IsSSPRRegistered: true, MethodsRegistered: []string{"fido2SecurityKey"}},
		{ID: "u2", IsMFARegistered: false, MethodsRegistered: []string{"sms"}},
		{ID: "u9", IsMFARegistered: true, MethodsRegistered: []string{"microsoftAuthenticatorPush"}},
	}
	got := computeRegistrationMetrics(members, report)
	if got.Listed != 2 {
		t.Fatalf("listed = %d, want the 2 members the report has caught up with", got.Listed)
	}
	assertPtrInt(t, "mfa_coverage", got.MFACoverage, 50)
	assertPtrInt(t, "mfa_phishing_resistant", got.MFAPhishingResistant, 50)
	assertPtrInt(t, "sspr_registered", got.SSPRRegistered, 50)
}

// In the registration report, a phone number is mobilePhone,
// alternateMobilePhone or officePhone. Each is used for SMS or a voice call.
func TestMfaWeakMethodOnlyCountsPhoneNumbers(t *testing.T) {
	for _, method := range []string{"mobilePhone", "alternateMobilePhone", "officePhone", "email"} {
		t.Run(method, func(t *testing.T) {
			graph := fakeGraphClient()
			graph.registrations = []microsoft.UserRegistrationDetail{
				{ID: "u1", IsMFARegistered: true, MethodsRegistered: []string{method}},
				{ID: "u2", IsMFARegistered: true, MethodsRegistered: []string{"microsoftAuthenticatorPush", "mobilePhone"}},
			}
			cfg := testConfig()
			cfg.GraphClient = graph

			assertPtrInt(t, "mfa_weak_method_only", collectTestArtifact(t, cfg).Posture.MFAWeakMethodOnly, 50)
		})
	}
}

// Failed interactive attempts update lastSignInDateTime, and non-interactive
// sign-ins do not. Inactivity is measured from lastSuccessfulSignInDateTime.
func TestInactiveUsersUseLastSuccessfulSignIn(t *testing.T) {
	const raw = `[
		{"id":"u1","accountEnabled":true,"userType":"Member","signInActivity":{"lastSignInDateTime":"2026-05-20T00:00:00Z","lastSuccessfulSignInDateTime":"2025-11-01T00:00:00Z"}},
		{"id":"u2","accountEnabled":true,"userType":"Member","signInActivity":{"lastSignInDateTime":"2026-01-01T00:00:00Z","lastSuccessfulSignInDateTime":"2026-05-24T00:00:00Z"}},
		{"id":"u3","accountEnabled":true,"userType":"Guest","signInActivity":{"lastSignInDateTime":"2026-05-20T00:00:00Z"}},
		{"id":"u4","accountEnabled":false,"userType":"Member","signInActivity":{"lastSignInDateTime":"2026-01-01T00:00:00Z","lastSuccessfulSignInDateTime":"2026-01-01T00:00:00Z"}}
	]`
	var users []microsoft.User
	if err := json.Unmarshal([]byte(raw), &users); err != nil {
		t.Fatal(err)
	}
	graph := fakeGraphClient()
	graph.signInUsers = users
	cfg := testConfig()
	cfg.GraphClient = graph

	artifact := collectTestArtifact(t, cfg)
	// u1 had only a failed attempt in the window and u3 never signed in
	// successfully. u2 signed in two days ago.
	assertPtrInt(t, "inactive_pct", artifact.Users.InactivePct, 67)
	assertPtrInt(t, "inactive_guest_pct", artifact.Users.InactiveGuestPct, 100)
	// Of the privileged users u1, u2 and u3, only u2 signed in successfully
	// in the last 90 days.
	assertPtrInt(t, "inactive_privileged_users_count", artifact.PrivilegedAccess.InactivePrivilegedUsersCount, 2)
}

func TestMfaCoverageZeroDenominator(t *testing.T) {
	graph := fakeGraphClient()
	graph.users = nil
	cfg := testConfig()
	cfg.GraphClient = graph

	artifact := collectTestArtifact(t, cfg)
	if artifact.Posture.MFACoverage != nil {
		t.Fatalf("expected null MFA coverage, got %v", *artifact.Posture.MFACoverage)
	}
}

func TestClock(t *testing.T) {
	cfg := testConfig()
	cfg.Clock = FixedClock{Time: time.Date(2026, 5, 26, 14, 12, 9, 0, time.UTC)}
	artifact := collectTestArtifact(t, cfg)
	if artifact.CollectedAt != "2026-05-26T14:12:09Z" {
		t.Fatalf("unexpected collected_at: %s", artifact.CollectedAt)
	}
}

func TestNormalizedIdp(t *testing.T) {
	artifact := collectTestArtifact(t, testConfig())
	idp := artifact.ToIDPPosture()
	if idp == nil {
		t.Fatal("expected normalized artifact")
	}
	if idp.Provider != "entra" {
		t.Fatalf("unexpected provider: %s", idp.Provider)
	}
	if got := idp.UserSecurity.MFACoveragePct.Value; got == nil || *got != 50 {
		t.Fatalf("unexpected MFA coverage: %#v", idp.UserSecurity.MFACoveragePct)
	}

	artifact.Users = Users{}
	artifact.Apps = nil
	artifact.Policy = nil
	artifact.PrivilegedAccess = nil
	if idp := artifact.ToIDPPosture(); idp != nil {
		t.Fatal("expected nil normalized artifact without normalized source fields")
	}
}

func TestSliceAGolden(t *testing.T) {
	cfg := testConfig()
	cfg.Clock = FixedClock{Time: time.Date(2026, 5, 26, 14, 12, 9, 0, time.UTC)}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Collect(context.Background(), componentsdk.LevelTrust)
	if err != nil {
		t.Fatal(err)
	}

	assertGoldenJSON(t, "../../testdata/golden/slice_a/entra.json", result.Entra)
	assertGoldenJSON(t, "../../testdata/golden/slice_a/idp-posture.json", result.EntraIDPPosture)

	artifacts := result.Artifacts()
	if len(artifacts) != 5 {
		t.Fatalf("expected 5 artifacts, got %d", len(artifacts))
	}
}

func collectTestArtifact(t *testing.T, cfg Config) *EntraArtifact {
	t.Helper()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := c.Collect(context.Background(), componentsdk.LevelTrust)
	if err != nil {
		t.Fatal(err)
	}
	if result.Entra == nil {
		t.Fatal("expected Entra artifact")
	}
	return result.Entra
}

func assertGoldenJSON(t *testing.T, relPath string, actual any) {
	t.Helper()
	got, err := json.MarshalIndent(actual, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')

	path := filepath.Clean(relPath)
	if os.Getenv("UPDATE_GOLDENS") != "" {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("golden mismatch for %s\nwant:\n%s\ngot:\n%s", path, want, got)
	}
}

func TestConfigErrorTypeIsPreserved(t *testing.T) {
	_, err := New(Config{})
	if err == nil {
		t.Fatal("expected error")
	}
	var configErr componentsdk.ConfigError
	if !errors.As(err, &configErr) {
		t.Fatalf("expected config error, got %T", err)
	}
}

// The appIds that join sp1 to app1 and sp2 to app2. sp3's app is registered
// in another tenant.
const (
	kitClientAppID1 = "aaaaaaaa-0000-4000-8000-000000000001"
	kitClientAppID2 = "aaaaaaaa-0000-4000-8000-000000000002"
	kitClientAppID3 = "aaaaaaaa-0000-4000-8000-000000000003"
)

const azureReaderRoleDefinitionID = "acdd72a7-3385-48ef-bd42-f606fba81ae7"

func fakeUserPrincipal(id, name string) *microsoft.DirectoryPrincipal {
	return &microsoft.DirectoryPrincipal{ODataType: "#microsoft.graph.user", ID: id, DisplayName: id, UserPrincipalName: name}
}

// fakeRoleAssignment is an Azure role assignment on the subscription, with
// the role definition's full resource ID.
func fakeRoleAssignment(id, subscriptionID, roleID, principalType, principalID string) microsoft.ARMRoleAssignment {
	return microsoft.ARMRoleAssignment{
		ID: id,
		Properties: microsoft.ARMRoleAssignmentProperties{
			RoleDefinitionID: "/subscriptions/" + subscriptionID + "/providers/Microsoft.Authorization/roleDefinitions/" + roleID,
			PrincipalType:    principalType,
			PrincipalID:      principalID,
			Scope:            "/subscriptions/" + subscriptionID,
		},
	}
}

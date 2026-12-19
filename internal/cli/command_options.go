package cli

import (
	"context"
	"io"
	"net/http"
	"time"

	"github.com/tinfoilsh/tinfoil-cli/internal/auth"
	"github.com/tinfoilsh/tinfoil-go/verify"
)

type attestSSHOptions struct {
	attestSSHHost    string
	attestSSHInstall bool
	attestSSHName    string
	attestSSHPort    uint
	attestSSHUser    string
	attestSSHYes     bool
}

type attestationVerifyOptions struct {
	jsonFile   string
	jsonOutput bool
}

type releasePublishOptions struct {
	publishNoAutoRenew bool
	publishProject     string
	publishPublic      bool
	publishVersion     string
}

type releaseRenewOptions struct {
	renewOff     bool
	renewProject string
	renewVersion string
}

type containerCancelOptions struct {
	cancelRollbackLatest bool
}

type containerConnectOptions struct {
	connectBindAddr string
	connectPort     uint
	connectReview   bool
}

type containerCreateOptions struct {
	createCustomDomain      string
	createDebug             bool
	createDisableCC         bool
	createDisplayOrder      int32
	createHost              string
	createMarkLatestRelease string
	createProject           string
	createReplaceID         string
	createRepo              string
	createRevision          string
	createSSHKeys           []string
	createSecrets           []string
	createSource            string
	createTag               string
	createVariables         []string
	createVolumes           []string
	createYes               bool
	createNetwork           networkPolicyOptions
}

type networkPolicyOptions struct {
	public, private                                  bool
	egress                                           string
	allow, allowContainers, remove, removeContainers []string
}

type containerDeleteOptions struct {
	deleteYes bool
}

type containerDeployOptions struct {
	deployCustomDomain      string
	deployDebug             string
	deployHost              string
	deployMarkLatestRelease string
	deploySSHKeys           []string
	deploySecrets           []string
	deployTag               string
	deployRelease           string
	deployVariables         []string
	deployVolumes           []string
}

type containerMetricsOptions struct {
	metricsTime string
}

type containerUpdateOptions struct {
	updateBlueGreen         bool
	updateCustomDomain      string
	updateDebug             string
	updateDryRun            bool
	updateHold              string
	updateHost              string
	updateMarkLatestRelease string
	updateSSHKeys           []string
	updateSecrets           []string
	updateTag               string
	updateRelease           string
	updateVariables         []string
	updateYes               bool
}

type forwardOptions struct {
	forwardPorts    []string
	forwardSealedTo string
	forwardStdio    uint
	// configReported is set by ssh and scp, which report a translated config
	// before they start this command as their proxy.
	configReported bool
}

type headersOptions struct {
	requestHeaders []string
}

type httpPostOptions struct {
	body   string
	stream bool
}

type identityOptions struct {
	attestSSHIdentity string
	// bunkerOwner is the owner key a member was given for the bunker it logs in to.
	bunkerOwner string
}

type modelListOptions struct {
	modelListLimit int
}

type modelStatusOptions struct {
	modelStatusLogs bool
	modelStatusWait bool
}

type modelUpdateOptions struct {
	modelUpdateCommit      string
	modelUpdateHFToken     string
	modelUpdateHFTokenFile string
	modelUpdateHost        string
	modelUpdateWait        bool
}

type modelWrapOptions struct {
	modelWrapCommit      string
	modelWrapHFToken     string
	modelWrapHFTokenFile string
	modelWrapHost        string
	modelWrapWait        bool
}

type outputOptions struct {
	outputFormat string
}

type projectSettingsOptions struct {
	projectSettingsHoldByDefault string
}

type projectUpdateOptions struct {
	projectUpdateHold              string
	projectUpdateInstanceIDs       []string
	projectUpdateMarkLatestRelease string
	projectUpdateTag               string
	projectUpdateRelease           string
	projectUpdateYes               bool
}

type proxyOptions struct {
	listenAddr string
	listenPort uint
	logFormat  string
}

type registrySetOptions struct {
	registryKeyFile  string
	registryToken    string
	registryUsername string
}

type repoBuildRunOptions struct {
	repoVersion string
}

type repoBuildStatusOptions struct {
	repoStatusVersion string
}

type repoConfigGetOptions struct {
	repoConfigRaw bool
}

type repoConfigPROptions struct {
	repoConfigFile string
	repoPRBody     string
}

type repoSecretOptions struct {
	secretSource string
}

type rootOptions struct {
	registryOrigin   func() (string, error)
	connections      connectionDependencies
	enclaveHost      string
	localConfigBytes []byte
	localConfigFile  string
	notices          func() io.Writer
	project          string
	publicRegistry   bool
	repo             string
	trace            bool
	verbose          bool
}

// pin is the workload the caller named with --repo and --project.
func (o *rootOptions) pin() verify.Pin {
	return verify.Pin{Repo: o.repo, Project: o.project}
}

type sandboxEvidenceVerifier func(doc, nonce []byte, pin verify.Pin) (attestedEvidence, error)

type connectionDependencies struct {
	proxyClient           func(context.Context, string, verify.Pin) (*http.Client, error)
	serveProxy            func(string, http.Handler) error
	verifySandboxEvidence sandboxEvidenceVerifier
	verifyRelease         func(streams commandIO, row containerView, custom bool) error
}

type commandDependencies struct {
	polling               *pollingOptions
	volumeStore           storageStoreFactory
	authSettings          *auth.BuildSettings
	credentials           credentialStoreFactory
	accountHTTP           *http.Client
	version               string
	updateTransport       http.RoundTripper
	in                    io.Reader
	out                   io.Writer
	err                   io.Writer
	proxyClient           func(context.Context, string, verify.Pin) (*http.Client, error)
	serveProxy            func(string, http.Handler) error
	openBrowser           func(string) error
	verifySandboxEvidence sandboxEvidenceVerifier
}

type pollingOptions struct {
	followInterval        time.Duration
	modelWrapPollInterval time.Duration
}

func defaultPollingOptions() *pollingOptions {
	return &pollingOptions{followInterval: defaultFollowInterval, modelWrapPollInterval: defaultModelWrapPollInterval}
}

func (d commandDependencies) browser() func(string) error {
	if d.openBrowser != nil {
		return d.openBrowser
	}
	return openBrowser
}

type sandboxActionOptions struct {
	sandboxYes bool
}

type secretValueOptions struct {
	secretValue     string
	secretValueFile string
}

type sshOptions struct {
	sshPort uint
	sshUser string
}

type sshKeyOptions struct {
	sshKeySandbox bool
}

type sshKeyCreateOptions struct {
	sshPublicKey     string
	sshPublicKeyFile string
}

type trustOptions struct {
	trustDangerous bool
	trustJSON      bool
}

type trustEnrollOptions struct {
	enrollmentRegistryID string
}

type trustSetOptions struct {
	trustSetMode   string
	trustSetPrune  bool
	trustSetRecord string
}

type tunnelOptions struct {
	allowDebug   bool
	tunnelAPIKey string
}

type volumeAttachOptions struct {
	volumeAttachAs string
}

type volumeCreateOptions struct {
	volumeCreateHost    string
	volumeCreateSandbox bool
	volumeCreateSize    string
}

type volumeDeleteOptions struct {
	volumeYes bool
}

type volumeRenameOptions struct {
	volumeRenameName string
}

type waitOptions struct {
	noWait bool
}

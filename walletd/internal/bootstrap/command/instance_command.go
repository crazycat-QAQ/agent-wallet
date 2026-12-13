//go:build linux || darwin

package command

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"time"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/localfs"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/adapters/storage/sqlite"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/auth"
	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/application/keyruntime"
	composition "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/composition"
	startupconfig "github.com/crazycat-QAQ/agent-wallet/walletd/internal/bootstrap/config"
	domaincore "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
	identitymodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/identity"
	secretmodel "github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/secret"
	storageports "github.com/crazycat-QAQ/agent-wallet/walletd/internal/ports/storage"
)

const commandTimeout = 30 * time.Second

// commandNode owns one store/lock and ONE runtime/cache. Dependencies remain
// private until later role-specific transport composition installs typed routes.
type commandNode struct {
	stopLife       context.CancelFunc
	store          *sqlite.Store
	keys           *keyruntime.KeyRuntime
	authenticators *auth.Authenticators
	authorizer     *auth.APIAuthorizer
	replay         *auth.ReplayGuard
	rotations      *keyruntime.CredentialRotations
	local          *composition.LocalNode
	policy         *composition.PolicyNode
	peer           interface {
		Close(context.Context) error
		Errors() <-chan error
	}
	agentAPI interface {
		Close(context.Context) error
		Errors() <-chan error
	}
	ownerAPI interface {
		Close(context.Context) error
		Errors() <-chan error
	}
	api interface {
		Close(context.Context) error
		Errors() <-chan error
	}
}

func (n *commandNode) close() error {
	var drained <-chan struct{}
	if n.local != nil {
		drained = n.local.StopNew()
	}
	if n.policy != nil {
		drained = n.policy.StopNew()
	}
	if drained != nil {
		grace, stop := context.WithTimeout(context.Background(), commandTimeout)
		select {
		case <-drained:
		case <-grace.Done():
		}
		stop()
	}
	if n.stopLife != nil {
		n.stopLife()
	}
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	if n.agentAPI != nil {
		if e := n.agentAPI.Close(ctx); e != nil {
			return e
		}
	}
	if n.ownerAPI != nil {
		if e := n.ownerAPI.Close(ctx); e != nil {
			return e
		}
	}
	if n.api != nil {
		if e := n.api.Close(ctx); e != nil {
			return e
		}
	}
	if n.peer != nil {
		if e := n.peer.Close(ctx); e != nil {
			return e
		}
	}
	if n.local != nil {
		n.local.Close()
	}
	if n.policy != nil {
		n.policy.Close()
	}
	// Workers and WebSocket handlers can no longer cross a final gate.
	var checkpointErr error
	if drained != nil {
		checkpointErr = n.store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			return tx.MPCSessions().Interrupt(tx.Context(), identitymodel.MessageTime(time.Now().UnixMilli()))
		})
	}
	// SQLite uses synchronous=FULL. Interrupt commits before destroying keys.
	// On drain failure keep the store/lock owned; never release it before keys.
	if n.keys != nil {
		if err := n.keys.Close(ctx); err != nil {
			return errors.Join(checkpointErr, err)
		}
	}
	return errors.Join(checkpointErr, n.store.Close(ctx))
}

func validateCommandConfig(cfg startupconfig.Config) error {
	if (identitymodel.InstanceInitParameters{InstanceID: cfg.InstanceID, NodeRole: cfg.NodeRole, Environment: cfg.Environment}).Validate() != nil ||
		cfg.MinimumOwnerVersion == 0 || uint64(cfg.MinimumOwnerVersion) > domaincore.MaxVersion ||
		!cfg.DevelopmentMode && cfg.AIUID == nil {
		return startupconfig.ErrInvalidConfig
	}
	if cfg.NodeRole == domaincore.RoleBackup && (len(cfg.TrustedJournalHeads) > 0 || cfg.ListenAddress != "" || len(cfg.EVMRPCProfiles) > 0 || cfg.EVMPreparation != nil || cfg.OwnerHTTPS.ListenAddress == "") {
		return startupconfig.ErrInvalidConfig
	}
	if startupconfig.ValidatePeerConfig(cfg) != nil || cfg.OwnerHTTPS.Validate() != nil {
		return startupconfig.ErrInvalidConfig
	}
	if cfg.NodeRole == domaincore.RolePolicy && cfg.EVMPreparation != nil {
		return startupconfig.ErrInvalidConfig
	}
	if cfg.ListenAddress != "" {
		parent := filepath.Dir(cfg.ListenAddress)
		data := filepath.Clean(cfg.DataDirectory)
		if !filepath.IsAbs(cfg.ListenAddress) || filepath.Clean(cfg.ListenAddress) != cfg.ListenAddress || len(cfg.ListenAddress) > 100 || strings.ContainsRune(cfg.ListenAddress, 0) || (cfg.NodeRole == domaincore.RoleLocal) == (filepath.Base(cfg.ListenAddress) == "admin.sock") || parent == data || strings.HasPrefix(parent, data+string(filepath.Separator)) || !cfg.DevelopmentMode && cfg.NodeRole == domaincore.RoleLocal && cfg.SocketGroupID == nil {
			return startupconfig.ErrInvalidConfig
		}
	}
	return nil
}

func openCommandStore(ctx context.Context, cfg startupconfig.Config, existing bool) (*sqlite.Store, error) {
	return openAuthorityStore(ctx, cfg, existing, false)
}
func openAuthorityStore(ctx context.Context, cfg startupconfig.Config, existing, declare bool) (*sqlite.Store, error) {
	var loss domaincore.NodeRole
	if declare {
		if !cfg.NodeRole.Valid() {
			return nil, domaincore.ErrInvalidArgument
		}
		loss = cfg.NodeRole
	}
	open := sqlite.Open
	if cfg.NodeRole == domaincore.RoleBackup {
		open = sqlite.OpenBackup
	}
	return open(ctx, sqlite.Options{AuthorityLoss: loss, Directory: localfs.Options{Path: cfg.DataDirectory, DevelopmentMode: cfg.DevelopmentMode, AIUID: cfg.AIUID, ExistingOnly: existing}})
}

func loadCommandNode(ctx, life context.Context, cfg startupconfig.Config, store *sqlite.Store) (_ *commandNode, err error) {
	n := &commandNode{store: store}
	// Caller retains store ownership on error; this method cleans only its keys.
	defer func() {
		if err != nil && n.keys != nil {
			_ = n.keys.Close(context.Background())
		}
	}()
	if err = store.Health(ctx); err != nil {
		return nil, err
	}
	if err = store.QuickCheck(ctx); err != nil {
		return nil, err
	}
	err = store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
		m, e := tx.Instances().Get(tx.Context(), cfg.InstanceID)
		if e != nil {
			return e
		}
		if m.NodeRole != cfg.NodeRole || m.Environment != cfg.Environment {
			return domaincore.ErrScopeMismatch
		}
		if m.State != domaincore.InstanceInitialized {
			return domaincore.ErrInvalidTransition
		}
		if m.OwnerPublicKeyVersion < uint64(cfg.MinimumOwnerVersion) {
			return domaincore.ErrVersionConflict
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if cfg.NodeRole != domaincore.RoleBackup {
		if err = store.VerifyAuthorityState(ctx, cfg.InstanceID, cfg.NodeRole, cfg.Environment, cfg.TrustedJournalHeads); err != nil {
			return nil, err
		}
		// The directory lease is exclusive at boot; no old in-memory handler can survive.
		if err = store.WithinTransaction(ctx, func(tx storageports.TxPorts) error {
			return tx.MPCSessions().Interrupt(tx.Context(), identitymodel.MessageTime(time.Now().UnixMilli()))
		}); err != nil {
			return nil, err
		}
	}
	registrar, err := composition.NewInitialCredentialRegistrar(store)
	if err != nil {
		return nil, err
	}
	if err = registrar.Ensure(ctx, cfg.InstanceID); err != nil {
		return nil, err
	}
	if n.keys, err = composition.NewKeyRuntime(store, cfg.InstanceID, cfg); err != nil {
		return nil, err
	}
	if _, err = inspectCommandNode(ctx, n, cfg); err != nil {
		return nil, err
	}
	if cfg.NodeRole == domaincore.RoleBackup {
		return n, nil
	}
	if n.authenticators, err = composition.NewAuthenticators(store, cfg.InstanceID, cfg); err != nil {
		return nil, err
	}
	if n.authorizer, err = composition.NewAPIAuthorizer(store, cfg.InstanceID, cfg); err != nil {
		return nil, err
	}
	if n.replay, err = composition.NewReplayGuard(store, cfg.InstanceID, cfg); err != nil {
		return nil, err
	}
	if n.rotations, err = composition.NewCredentialRotations(n.keys); err != nil {
		return nil, err
	}
	if cfg.NodeRole == domaincore.RoleLocal {
		if n.local, err = composition.NewLocalNodeWithLifetime(ctx, life, store, n.keys, cfg); err != nil {
			return nil, err
		}
	} else if cfg.NodeRole == domaincore.RolePolicy {
		if n.policy, err = composition.NewPolicyNodeWithLifetime(ctx, life, store, n.keys, cfg); err != nil {
			return nil, err
		}
	}
	return n, nil
}

type commandStatus struct {
	PreparationLimit uint64                          `json:"preparation_max_outstanding,omitempty"`
	AuthorityState   string                          `json:"authority_state,omitempty"`
	InstanceID       domaincore.InstanceID           `json:"instance_id"`
	NodeRole         domaincore.NodeRole             `json:"node_role"`
	Environment      string                          `json:"environment"`
	State            string                          `json:"state"`
	Ready            bool                            `json:"identity_ready"` // Identity lifecycle only, NOT wallet readiness.
	OwnerVersion     identitymodel.CredentialVersion `json:"owner_credential_version"`
	DeviceVersion    domaincore.StateVersion         `json:"device_credential_version"`
	DeviceID         string                          `json:"device_id"`
	DeviceKeyID      string                          `json:"device_key_id"`
	AuditKeyID       string                          `json:"audit_key_id"`
	OperationID      domaincore.OperationID          `json:"operation_id,omitempty"`
}

func inspectCommandNode(ctx context.Context, n *commandNode, cfg startupconfig.Config) (commandStatus, error) {
	v, err := n.keys.InspectIdentity(ctx)
	if err != nil {
		return commandStatus{}, err
	}
	if v.Device.InstanceID != cfg.InstanceID || v.Device.NodeRole != cfg.NodeRole || v.Device.Environment != cfg.Environment {
		return commandStatus{}, domaincore.ErrScopeMismatch
	}
	if v.OwnerCredentialVersion < cfg.MinimumOwnerVersion {
		return commandStatus{}, domaincore.ErrVersionConflict
	}
	lock, err := n.keys.InstanceLocker().Status(ctx, cfg.InstanceID)
	if err != nil {
		return commandStatus{}, err
	}
	state := "SEALED"
	if lock.Unlocked {
		state = "UNSEALED"
	}
	var limit uint64
	if cfg.EVMPreparation != nil {
		limit = cfg.EVMPreparation.MaxOutstanding
	}
	return commandStatus{PreparationLimit: limit, AuthorityState: n.store.AuthorityStatus(cfg.NodeRole), InstanceID: cfg.InstanceID, NodeRole: cfg.NodeRole, Environment: cfg.Environment, State: state, Ready: lock.Unlocked, OwnerVersion: v.OwnerCredentialVersion, DeviceVersion: v.Device.CredentialVersion, DeviceID: v.Device.DeviceID(), DeviceKeyID: hex.EncodeToString(v.Device.KeyID[:]), AuditKeyID: hex.EncodeToString(v.AuditKeyID[:])}, nil
}

// The observer shares the business UOW. A busy transaction is not an identity
// failure; retry on the next tick. This snapshot never authorizes API/key use.
func refreshCommandNode(ctx context.Context, n *commandNode, cfg startupconfig.Config, previous commandStatus) (commandStatus, error) {
	current, err := inspectCommandNode(ctx, n, cfg)
	if errors.Is(err, domaincore.ErrTransactionInUse) {
		return previous, nil
	}
	return current, err
}

func executeLifecycle(ctx context.Context, opts commandOptions, stdout, stderr io.Writer) (err error) {
	startup, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	data, err := localfs.ReadStartupFile(startup, opts.config, startupconfig.MaxConfigBytes)
	if err != nil {
		return err
	}
	cfg, err := startupconfig.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err = validateCommandConfig(cfg); err != nil {
		return err
	}
	if !cfg.DevelopmentMode {
		if err = localfs.CheckInstallation(startup, cfg.ServiceFiles); err != nil {
			return err
		}
	}
	logger, err := startupconfig.NewLogger(stderr, cfg.LogLevel)
	if err != nil {
		return err
	}
	cfg.Logger = logger
	if opts.command == "config-check" {
		return checkDeployment(startup, cfg, stdout)
	}
	var req identitymodel.InstanceIdentityInitRequest
	if opts.command == "init" {
		if cfg.MinimumOwnerVersion != 1 {
			return startupconfig.ErrInvalidConfig
		}
		data, err = localfs.ReadStartupFile(startup, opts.request, startupconfig.MaxConfigBytes)
		if err != nil {
			return err
		}
		req, err = decodeInitDocument(data)
		if err != nil {
			return err
		}
		if req.Intent.InstanceInitParameters != (identitymodel.InstanceInitParameters{InstanceID: cfg.InstanceID, NodeRole: cfg.NodeRole, Environment: cfg.Environment}) {
			return domaincore.ErrScopeMismatch
		}
	}
	var password secretmodel.SecretBytes
	if opts.passwordFD >= 0 {
		password, err = readPasswordFD(startup, opts.passwordFD)
		if err != nil {
			return err
		}
		defer password.Destroy()
	}
	// Input parsing and password reads have their own short deadline. A valid
	// large snapshot gets the storage migration budget before listeners start.
	cancel()
	openCtx, finishOpen := context.WithTimeout(ctx, sqlite.StartupMigrationTimeout)
	store, err := openAuthorityStore(openCtx, cfg, opts.command != "init", opts.authorityState != "")
	finishOpen()
	if err != nil {
		return err
	}
	startup, cancel = context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	n := &commandNode{store: store}
	defer func() {
		if e := n.close(); e != nil && err == nil {
			err = e
		}
	}()
	if opts.command == "clean-storage" || opts.command == "owner-pin" || instancePasswordCommand(opts.command) {
		n.keys, err = composition.NewKeyRuntime(store, cfg.InstanceID, cfg)
		if err != nil {
			return err
		}
		view, e := n.keys.InspectIdentity(startup)
		if e != nil {
			return e
		}
		if view.Device.Environment != cfg.Environment || view.Device.NodeRole != cfg.NodeRole || view.OwnerCredentialVersion < cfg.MinimumOwnerVersion {
			return domaincore.ErrScopeMismatch
		}

		if opts.command == "clean-storage" {
			if e := store.CleanProtectorHistory(ctx); e != nil {
				return e
			}
			return json.NewEncoder(stdout).Encode(map[string]any{"instance_id": cfg.InstanceID, "cleanup": "COMPLETE"})
		}
		if instancePasswordCommand(opts.command) {
			return instancePassword(startup, n, cfg, opts, stdout)
		}

		lease, e := n.keys.InstanceLocker().Unseal(startup, cfg.InstanceID, secretmodel.UnlockRequest{Password: password, Policy: secretmodel.UnlockPolicy{Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeInstanceAuthentication}}})
		password.Destroy()
		if e != nil {
			return e
		}
		if cfg.NodeRole == domaincore.RoleBackup {
			return json.NewEncoder(stdout).Encode(view.Device)
		}
		pin, e := n.keys.ProvisionOwnerRecipient(startup, lease, cfg.RecipientVersion())
		if e != nil {
			return e
		}
		return json.NewEncoder(stdout).Encode(pin)
	}
	if opts.command == "init" {
		initializer, e := composition.NewInstanceIdentityInitializer(store)
		if e != nil {
			return e
		}
		req.Password = password
		_, e = initializer.Initialize(startup, req)
		password.Destroy()
		if e != nil {
			return e
		}
	}
	life, stopLife := context.WithCancel(context.WithoutCancel(ctx))
	n, err = loadCommandNode(startup, life, cfg, store)
	if err != nil {
		// Keep the cleanup owner even when composition returns a nil node.
		stopLife()
		n = &commandNode{store: store}
		return err
	}
	n.stopLife = stopLife
	var backupLease secretmodel.InstanceUnlockLease
	if opts.command == "run" && opts.passwordFD >= 0 {
		// This is protected OS-administrator startup, not an Agent/API route.
		// The lease stays private; neither stdout nor logs serialize its token.
		lease, e := n.keys.InstanceLocker().Unseal(startup, cfg.InstanceID, secretmodel.UnlockRequest{Password: password, Policy: secretmodel.UnlockPolicy{UntilSealed: cfg.NodeRole != domaincore.RoleBackup, Purposes: []secretmodel.SecretPurpose{secretmodel.PurposeDeviceAudit, secretmodel.PurposeMTLS, secretmodel.PurposeInstanceAuthentication}}})
		password.Destroy()
		if e != nil {
			return e
		}
		if n.local != nil {
			err = n.local.InstallStartupLease(startup, lease)
		} else if cfg.NodeRole == domaincore.RoleBackup {
			backupLease = lease
		} else {
			err = n.policy.InstallStartupLease(startup, lease)
		}
		if err != nil {
			return err
		}
	}
	status, err := inspectCommandNode(startup, n, cfg)
	if err != nil {
		return err
	}
	if opts.command == "init" {
		status.OperationID = req.Intent.OperationID
	}
	var agentErrors <-chan error
	if opts.command == "run" && cfg.AgentHTTPS.ListenAddress != "" {
		server, e := composition.NewAgentHTTPS(life, n.local, cfg)
		if e != nil {
			return e
		}
		n.agentAPI = server
		agentErrors = server.Errors()
	}
	var ownerErrors <-chan error
	if opts.command == "run" && cfg.OwnerHTTPS.ListenAddress != "" {
		if cfg.NodeRole == domaincore.RoleBackup {
			n.ownerAPI, err = composition.StartBackupHTTPS(life, store, n.keys, cfg, backupLease)
		} else if n.local != nil {
			n.ownerAPI, err = n.local.StartOwnerHTTPS(life, cfg.OwnerHTTPS)
		} else {
			n.ownerAPI, err = n.policy.StartOwnerHTTPS(life, cfg.OwnerHTTPS)
		}
		if err != nil {
			n.ownerAPI = nil
			return err
		}
		ownerErrors = n.ownerAPI.Errors()
	}
	var peerErrors <-chan error
	if opts.command == "run" && cfg.PeerListenAddress != "" {
		n.peer, err = composition.NewPolicyPeerAPI(life, n.policy, cfg)
		if err != nil {
			return err
		}
		peerErrors = n.peer.Errors()
	}
	var apiErrors <-chan error
	if opts.command == "run" && cfg.ListenAddress != "" {
		if cfg.NodeRole == domaincore.RoleLocal {
			n.api, err = composition.NewLocalAPI(life, n.local, cfg)
		} else {
			n.api, err = composition.NewPolicyAPI(life, n.policy, cfg)
		}
		if err != nil {
			return err
		}
		apiErrors = n.api.Errors()
	}
	if err = json.NewEncoder(stdout).Encode(status); err != nil {
		return errors.New("OUTPUT_FAILED")
	}
	if opts.command == "init" {
		return nil
	}
	cancel() // No startup timeout is retained as the process lifetime.
	logger.Info("instance running", "state", status.State, "identity_ready", status.Ready, "local_api", n.api != nil)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case e := <-agentErrors:
			return e
		case e := <-ownerErrors:
			return e
		case e := <-peerErrors:
			return e
		case e := <-apiErrors:
			return e
		case <-ctx.Done():
			logger.Info("instance stopping")
			return nil
		case <-ticker.C:
			current, e := refreshCommandNode(ctx, n, cfg, status)
			if e != nil {
				if ctx.Err() != nil {
					return nil
				}
				return e
			}
			if current != status {
				logger.Info("instance identity state changed", "state", current.State, "ready", current.Ready)
				status = current
			}
		}
	}
}

func commandErrorCode(err error) string {
	for _, reason := range []error{domaincore.ErrMigrationRequired, domaincore.ErrSchemaTooNew, domaincore.ErrMigrationChecksum, domaincore.ErrMigrationHistory, domaincore.ErrMigrationFailed} {
		if errors.Is(err, reason) {
			return domaincore.ErrMigrationRequired.Error()
		}
	}
	var public domaincore.ErrorCode
	if errors.As(err, &public) && public.Valid() {
		return public.Error()
	}
	var secret domaincore.SecretErrorCode
	if errors.As(err, &secret) && secret.Valid() {
		return secret.Error()
	}
	if errors.Is(err, startupconfig.ErrInvalidConfig) {
		return "INVALID_CONFIG"
	}
	if errors.Is(err, context.Canceled) {
		return "CANCELLED"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "DEADLINE_EXCEEDED"
	}
	// Raw reader/writer/OS/driver failures and panic text never reach the log.
	return "COMMAND_FAILED"
}

package auth

import (
	"cmp"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tinfoilsh/tinfoil-cli/internal/keybundle"
)

const (
	deviceCodeGrant    = "urn:ietf:params:oauth:grant-type:device_code"
	devicePollInterval = 5 * time.Second
	deviceSlowDown     = 5 * time.Second
	maxDeviceSeconds   = int64(math.MaxInt64 / time.Second)
	keySyncRelayPath   = "/key-sync/"
	keySyncPoll        = 2 * time.Second
)

func (s *Service) DeviceLogin(ctx context.Context, progress LoginProgress) (*Grant, error) {
	scopes, err := s.settings.scopes()
	if err != nil {
		return nil, err
	}
	reply, err := s.clerkPost(ctx, "/oauth/device_authorization", url.Values{"client_id": {s.settings.ClientID},
		"scope": {strings.Join(scopes, " ") + " " + clerkEmailScope}, "resource": {s.settings.APIOrigin}})
	if err != nil {
		return nil, err
	}
	var device struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int64  `json:"expires_in"`
		Interval                int64  `json:"interval"`
	}
	err = json.Unmarshal(reply, &device)
	link := cmp.Or(device.VerificationURIComplete, device.VerificationURI)
	if err != nil || device.DeviceCode == "" || !printableASCII(device.UserCode) || !strings.HasPrefix(link, "https://") ||
		!printableASCII(link) || device.ExpiresIn <= 0 || device.ExpiresIn > maxDeviceSeconds || device.Interval < 0 || device.Interval > device.ExpiresIn {
		return nil, errors.New("Clerk returned an invalid device authorization response")
	}
	ctx, stop := context.WithTimeout(ctx, time.Duration(device.ExpiresIn)*time.Second)
	defer stop()
	if progress.Verify != nil {
		progress.Verify(link, device.UserCode)
	}
	interval := cmp.Or(time.Duration(device.Interval)*time.Second, devicePollInterval)
	form := url.Values{"grant_type": {deviceCodeGrant}, "device_code": {device.DeviceCode}}
	for {
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("sign-in did not complete: %w", context.Cause(ctx))
		case <-time.After(interval):
		}
		tokens, err := s.clerkToken(ctx, form, scopes)
		failure, rejected := errors.AsType[*clerkError](err)
		_, unreachable := errors.AsType[*url.Error](err)
		switch {
		case rejected && failure.code == "slow_down":
			interval += deviceSlowDown
		case rejected && (failure.code == "authorization_pending" || failure.status >= http.StatusInternalServerError), unreachable:
		case rejected && failure.code == "access_denied":
			return nil, errors.New("sign-in was denied in the browser")
		case rejected && failure.code == "expired_token":
			return nil, errors.New("the sign-in code expired; run `tinfoil login --remote` again")
		case err != nil:
			return nil, err
		default:
			c := &loginCeremony{service: s, ctx: ctx}
			grant, err := c.signIn(tokens)
			if err == nil && progress.SignedIn != nil {
				progress.SignedIn(cmp.Or(c.email, grant.UserID), cmp.Or(c.org, grant.Account))
			}
			return grant, err
		}
	}
}

func (s *Service) RelayKeySync(ctx context.Context, grant *Grant, perimeter, domain string, progress LoginProgress) error {
	targets, err := s.settings.syncTargets()
	if err != nil {
		return fmt.Errorf("signed in, but %w", err)
	}
	expires := time.Now().Add(loginLifetime)
	ctx, stop := context.WithDeadline(ctx, expires)
	defer stop()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	request := keybundle.SyncRequest{HPKEPublicKey: private.PublicKey().Bytes(), Request: randomB64U(32),
		UserID: grant.UserID, Account: grant.Account, Expires: expires.Unix(), Perimeter: perimeter}
	if progress.Verify != nil {
		progress.Verify(keybundle.LaunchURL(request, targets), keybundle.ConfirmationCode(keybundle.CanonicalRequest(request, targets)))
	}
	relay := "https://" + domain + keySyncRelayPath + request.Request
	var pending error
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("signed in, but key sync did not complete: %w; run `tinfoil login --remote --sync` to try again", cmp.Or(pending, context.Cause(ctx)))
		case <-time.After(keySyncPoll):
		}
		payload, err := s.collectKeySync(ctx, relay)
		if err != nil {
			pending = err
			continue
		}
		envelope, err := keybundle.OpenSyncEnvelope(private, request, targets, payload)
		if err != nil {
			return err
		}
		defer clear(envelope.DEK)
		return (&loginCeremony{service: s, ctx: ctx, grant: grant, targets: targets}).saveSyncedKey(envelope)
	}
}

// collectKeySync returns the sealed keys, or why they have not arrived yet.
func (s *Service) collectKeySync(ctx context.Context, relay string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, relay, nil)
	if err != nil {
		return "", err
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("the Perimeter answered %s", resp.Status)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, keybundle.MaxKeySyncPayloadChars+1))
	return string(payload), err
}

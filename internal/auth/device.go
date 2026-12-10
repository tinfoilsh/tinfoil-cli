package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	deviceCodeGrant    = "urn:ietf:params:oauth:grant-type:device_code"
	devicePollInterval = 5 * time.Second
	deviceSlowDown     = 5 * time.Second
	maxDeviceSeconds   = int64(math.MaxInt64 / time.Second)
)

func (s *Service) DeviceLogin(ctx context.Context, progress LoginProgress) error {
	scopes, err := s.settings.scopes()
	if err != nil {
		return err
	}
	reply, err := s.clerkPost(ctx, "/oauth/device_authorization", url.Values{"client_id": {s.settings.ClientID},
		"scope": {strings.Join(scopes, " ") + " " + clerkEmailScope}, "resource": {s.settings.APIOrigin}})
	if err != nil {
		return err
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
		return errors.New("Clerk returned an invalid device authorization response")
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
			return fmt.Errorf("sign-in did not complete: %w", context.Cause(ctx))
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
			return errors.New("sign-in was denied in the browser")
		case rejected && failure.code == "expired_token":
			return errors.New("the sign-in code expired; run `tinfoil login --device` again")
		case err != nil:
			return err
		default:
			grant, email, orgName, err := s.signIn(ctx, tokens)
			if err == nil && progress.SignedIn != nil {
				progress.SignedIn(cmp.Or(email, grant.UserID), cmp.Or(orgName, grant.Account))
			}
			return err
		}
	}
}

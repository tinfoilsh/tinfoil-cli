package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	deviceCodeGrant    = "urn:ietf:params:oauth:grant-type:device_code"
	devicePollInterval = 5 * time.Second
	deviceSlowDown     = 5 * time.Second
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
		Interval                int64  `json:"interval"`
	}
	err = json.Unmarshal(reply, &device)
	link := cmp.Or(device.VerificationURIComplete, device.VerificationURI)
	if err != nil || device.DeviceCode == "" || !printableASCII(device.UserCode) || !strings.HasPrefix(link, "https://") ||
		!printableASCII(link) || device.Interval < 0 {
		return errors.New("Clerk returned an invalid device authorization response")
	}
	ctx, stop := context.WithTimeout(ctx, loginLifetime)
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
		if failure, ok := errors.AsType[*clerkError](err); ok {
			switch failure.code {
			case "slow_down":
				interval += deviceSlowDown
				continue
			case "authorization_pending":
				continue
			}
		}
		if err != nil {
			return err
		}
		grant, email, orgName, err := s.signIn(ctx, tokens)
		if err == nil && progress.SignedIn != nil {
			progress.SignedIn(cmp.Or(email, grant.UserID), cmp.Or(orgName, grant.Account))
		}
		return err
	}
}

package auth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tinfoilsh/tinfoil-cli/internal/controlplane"
	"github.com/tinfoilsh/tinfoil-cli/internal/keybundle"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDeviceLogin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		service := testService(t, "https://clerk.example")
		clerk := &fakeClerk{user: "user_owner", account: "org_b"}
		device := map[string]any{"device_code": "device-secret", "user_code": "WDJB-MJHT", "verification_uri": "https://accounts.example/device", "expires_in": 60, "interval": 2}
		login := func(progress LoginProgress) error {
			_, err := service.DeviceLogin(t.Context(), progress)
			return err
		}
		var replies []string
		var polls []time.Duration
		start := time.Now()
		service.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			switch r.URL.Path {
			case "/oauth/device_authorization":
				r.ParseForm()
				require.Equal(t, "fixture-client", r.PostForm.Get("client_id"))
				require.Equal(t, "offline_access user:org:read api:full email", r.PostForm.Get("scope"))
				require.Equal(t, service.settings.APIOrigin, r.PostForm.Get("resource"))
				json.NewEncoder(w).Encode(device)
			case "/oauth/token":
				r.ParseForm()
				require.Equal(t, "fixture-client", r.PostForm.Get("client_id"))
				require.Equal(t, service.settings.APIOrigin, r.PostForm.Get("resource"))
				require.Equal(t, deviceCodeGrant, r.PostForm.Get("grant_type"))
				require.Equal(t, "device-secret", r.PostForm.Get("device_code"))
				polls = append(polls, time.Since(start))
				reply := "authorization_pending"
				if len(replies) > 0 {
					reply, replies = replies[0], replies[1:]
				}
				switch reply {
				case "offline":
					return nil, errors.New("network unreachable")
				case "unavailable":
					w.WriteHeader(http.StatusServiceUnavailable)
				case "approved":
					clerk.ServeHTTP(w, r)
				default:
					w.WriteHeader(http.StatusBadRequest)
					json.NewEncoder(w).Encode(map[string]string{"error": reply})
				}
			default:
				clerk.ServeHTTP(w, r)
			}
			return w.Result(), nil
		})

		replies = []string{"authorization_pending", "slow_down", "offline", "unavailable", "approved"}
		var shown string
		require.NoError(t, login(LoginProgress{Verify: func(link, code string) { shown = link + " " + code }}))
		require.Equal(t, "https://accounts.example/device WDJB-MJHT", shown)
		require.Equal(t, []time.Duration{2 * time.Second, 4 * time.Second, 11 * time.Second, 18 * time.Second, 25 * time.Second}, polls, "slow_down adds 5s; outages are retried")
		grant, err := service.CurrentGrant()
		require.NoError(t, err)
		require.Equal(t, "user_owner", grant.UserID)
		require.Equal(t, "org_b", grant.Account)

		replies = []string{"access_denied"}
		require.ErrorContains(t, login(LoginProgress{}), "denied")

		begun := time.Now()
		require.ErrorContains(t, login(LoginProgress{}), "did not complete")
		require.Equal(t, 60*time.Second, time.Since(begun), "polling stops when the device code expires")

		device["interval"] = 61
		require.ErrorContains(t, login(LoginProgress{}), "invalid device authorization response")
	})
}

func TestRelayKeySync(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const perimeter = "8f14e45f-ceea-467a-9d4f-6c1b2f3a4b5c"
		service := testService(t, "https://clerk.example")
		grant := fixtureGrant(service, "user_owner")
		require.NoError(t, service.commitLogin(t.Context(), grant))
		targets, err := service.settings.syncTargets()
		require.NoError(t, err)
		dek, dekID := make([]byte, 32), randomB64U(16)
		encrypted, err := keybundle.Seal(&keybundle.Payload{Version: 1, Resources: []keybundle.Resource{}}, dek,
			keybundle.Context{APIOrigin: targets.APIOrigin, UserID: grant.UserID, DEKID: dekID})
		require.NoError(t, err)
		var request keybundle.SyncRequest
		var replies []string
		idle := "pending"
		service.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			if r.URL.Path == controlplane.KeyStatePath {
				json.NewEncoder(w).Encode(controlplane.KeyState{DEKID: &dekID, EncryptedMK: &encrypted})
				return w.Result(), nil
			}
			require.Equal(t, "https://perimeter.example/key-sync/"+request.Request, r.URL.String())
			reply := idle
			if len(replies) > 0 {
				reply, replies = replies[0], replies[1:]
			}
			switch reply {
			case "offline":
				return nil, errors.New("no route to host")
			case "unavailable":
				w.WriteHeader(http.StatusServiceUnavailable)
			case "refused":
				w.WriteHeader(http.StatusForbidden)
			case "keys":
				io.WriteString(w, sealKeySync(t, request, targets, keybundle.SyncEnvelope{V: 1, Request: request.Request, UserID: request.UserID,
					Expires: request.Expires, DEKID: dekID, DEK: dek}))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
			return w.Result(), nil
		})
		relay := func() error {
			return service.RelayKeySync(t.Context(), grant, perimeter, "perimeter.example",
				LoginProgress{Verify: func(link, _ string) { request = launchedRequest(t, link) }})
		}

		replies = []string{"offline", "unavailable", "pending", "keys"}
		require.NoError(t, relay())
		require.Equal(t, perimeter, request.Perimeter, "the confirmation code covers the relaying Perimeter")
		synced, err := service.SyncedKey(grant, grant.UserID)
		require.NoError(t, err)
		require.Equal(t, dek, []byte(synced.DEK))

		replies = []string{"refused"}
		require.ErrorContains(t, relay(), "refused the key sync")

		idle = "offline"
		begun := time.Now()
		require.ErrorContains(t, relay(), "did not complete: Get \"https://perimeter.example/key-sync/"+request.Request+"\": no route to host")
		require.Equal(t, loginLifetime, time.Since(begun))
	})
}

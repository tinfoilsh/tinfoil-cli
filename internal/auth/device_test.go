package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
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
				json.NewEncoder(w).Encode(device)
			case "/oauth/token":
				r.ParseForm()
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

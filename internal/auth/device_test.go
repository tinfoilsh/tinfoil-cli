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
		var replies []string
		var polls []time.Duration
		start := time.Now()
		service.http.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			r.ParseForm()
			switch r.URL.Path {
			case "/oauth/device_authorization":
				require.Equal(t, service.settings.APIOrigin, r.PostForm.Get("resource"))
				json.NewEncoder(w).Encode(map[string]any{"device_code": "device-secret", "user_code": "WDJB-MJHT",
					"verification_uri": "https://accounts.example/device", "expires_in": 60, "interval": 2})
			case "/oauth/token":
				require.Equal(t, "device-secret", r.PostForm.Get("device_code"))
				polls = append(polls, time.Since(start))
				reply := "authorization_pending"
				if len(replies) > 0 {
					reply, replies = replies[0], replies[1:]
				}
				switch reply {
				case "offline":
					return nil, errors.New("network unreachable")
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

		replies = []string{"slow_down", "offline", "approved"}
		grant, err := service.DeviceLogin(t.Context(), LoginProgress{})
		require.NoError(t, err)
		require.Equal(t, "org_b", grant.Account)
		require.Equal(t, []time.Duration{2 * time.Second, 9 * time.Second, 16 * time.Second}, polls, "slow_down adds 5s; outages are retried")

		replies = []string{"access_denied"}
		_, err = service.DeviceLogin(t.Context(), LoginProgress{})
		require.ErrorContains(t, err, "denied")

		begun := time.Now()
		_, err = service.DeviceLogin(t.Context(), LoginProgress{})
		require.ErrorContains(t, err, "did not complete")
		require.Equal(t, 60*time.Second, time.Since(begun), "polling stops when the device code expires")
	})
}

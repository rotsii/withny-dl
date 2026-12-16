// Package api provide a client for the withny API.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/Darkness4/withny-dl/notify/notifier"
	"github.com/Darkness4/withny-dl/utils"
	"github.com/Darkness4/withny-dl/utils/useragent"
	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/zerolog/log"
)

const (
	apiURL = "https://www.withny.fun/api"
	// meURL replaces the old NextAuth /auth/session + /auth/csrf endpoints.
	// Withny now answers {"user": {...}} when the session cookie is valid and 401 otherwise.
	meURL               = apiURL + "/auth/me"
	userURL             = apiURL + "/user"
	streamsURL          = apiURL + "/streams"
	streamsWithRoomsURL = apiURL + "/streams/with-rooms"
	streamPlaybackURL   = streamsURL + "/%s/playback-url"

	// sessionCookieName is the cookie that holds the login session.
	// Copy its value from the browser (DevTools > Application > Cookies) into sessionToken.
	sessionCookieName = "__Host-withny.sid"

	// cookieSessionMarker is stored as AccessToken. The new Withny API has no access token
	// (the cookie is the credential), but the credentials cache refuses to store an empty one.
	// It is never sent as a bearer token.
	cookieSessionMarker = "cookie-session"
)

// maintenanceKeyword is used to check if the API is actually in maintenance.
// This is used because Withny returns an OK response even if the API is in maintenance.
const maintenanceKeyword = "メンテナンス"

// mapMaintenanceToHTTPError maps the maintenance keyword to the correct HTTP error.
func mapMaintenanceToHTTPError(url, method, body string) error {
	if strings.Contains(body, maintenanceKeyword) {
		return HTTPError{
			URL:    url,
			Method: method,
			Status: http.StatusServiceUnavailable,
			Body:   "maintenance",
		}
	}
	return nil
}

// HTTPError represents an HTTP error.
type HTTPError struct {
	Status int
	Body   string
	Method string
	URL    string
}

// Error returns the error message.
func (e HTTPError) Error() string {
	return fmt.Sprintf("HTTP error %s %s, code=%d, body=%s", e.Method, e.URL, e.Status, e.Body)
}

// ErrStreamNotFound is when no stream is found when looking for the playback URL.
var ErrStreamNotFound = errors.New("stream not found")

// UnauthorizedError is when the request is unauthorized.
type UnauthorizedError struct {
	Body string
}

// Error returns the error message.
func (e UnauthorizedError) Error() string {
	return fmt.Sprintf("unauthorized: %s", e.Body)
}

// Claims is the JWT claims for the withny API.
type Claims struct {
	jwt.RegisteredClaims
	UserUUID  string `json:"userUuid"`
	TokenUUID string `json:"tokenUuid"`
	Scope     string `json:"scope"`
}

// Credentials is the credentials for the withny API.
type Credentials struct {
	SessionToken string
	AccessToken  string
}

// SavedCredentials is the saved credentials given by the user for the withny API.
type SavedCredentials struct {
	SessionToken string `yaml:"sessionToken" json:"sessionToken"`
}

// Hash returns the hash of the credentials.
func (r SavedCredentials) Hash() string {
	return utils.Hash(r)
}

// CredentialsReader is an interface for reading saved credentials.
type CredentialsReader interface {
	Read() (SavedCredentials, error)
}

// CachedCredentials is the information stored in the cached file.
type CachedCredentials struct {
	Credentials

	// Hash is used to invalidate when the original secret changes.
	Hash string
}

// CredentialsCache is an interface for caching credentials.
type CredentialsCache interface {
	// Set writes the credentials to a file.
	Set(creds Credentials) error
	// Set writes the credentials to a file, but store the hash of the credentials.
	Init(hash string) error
	// Get reads the credentials from a file.
	Get() (CachedCredentials, error)
	// Invalidate removes the credentials file.
	Invalidate() error
}

// ClientOptions is the options for the withny API client.
type ClientOptions struct {
	clearCredentialCacheOnFailureAfter int
	userAgent                          string
	loginRetryDelay                    time.Duration
}

// ClientOption is a function that configures the withny API client.
type ClientOption func(*ClientOptions)

// Client is a withny API client.
type Client struct {
	*http.Client
	credentialsReader                  CredentialsReader
	credentialsCache                   CredentialsCache
	clearCredentialCacheOnFailureAfter int
	userAgent                          string
	loginRetryDelay                    time.Duration
}

// WithClearCredentialCacheOnFailureAfter sets the number of times to retry
// before clearing the credentials cache.
func WithClearCredentialCacheOnFailureAfter(i int) ClientOption {
	return func(opts *ClientOptions) {
		opts.clearCredentialCacheOnFailureAfter = i
	}
}

// WithUserAgent sets the user agent for the client.
func WithUserAgent(ua string) ClientOption {
	return func(opts *ClientOptions) {
		opts.userAgent = ua
	}
}

// WithLoginRetryDelay sets the delay between login retries.
func WithLoginRetryDelay(d time.Duration) ClientOption {
	return func(opts *ClientOptions) {
		opts.loginRetryDelay = d
	}
}

// NewClient creates a new withny API client.
func NewClient(
	client *http.Client,
	reader CredentialsReader,
	cache CredentialsCache,
	opt ...ClientOption,
) *Client {
	if reader == nil {
		log.Warn().Msg("no user and password provided")
	}
	if cache == nil {
		log.Panic().Msg("no credentials cache provided")
	}
	if reader == nil {
		log.Panic().Msg("no credentials reader provided")
	}
	if client.Jar == nil {
		jar, err := cookiejar.New(nil)
		if err != nil {
			log.Panic().Err(err).Msg("failed to create cookie jar")
		}
		client.Jar = jar
	}
	opts := &ClientOptions{}
	for _, o := range opt {
		o(opts)
	}
	if opts.clearCredentialCacheOnFailureAfter == 0 {
		opts.clearCredentialCacheOnFailureAfter = 10
	}
	if opts.userAgent == "" {
		opts.userAgent = useragent.Get()
		log.Info().
			Str("User-Agent", opts.userAgent).
			Msg("no user agent provided, using predefined user agent")
	}
	if opts.loginRetryDelay == 0 {
		opts.loginRetryDelay = 60 * time.Second
	}
	return &Client{
		Client:                             client,
		credentialsReader:                  reader,
		credentialsCache:                   cache,
		clearCredentialCacheOnFailureAfter: opts.clearCredentialCacheOnFailureAfter,
		userAgent:                          opts.userAgent,
		loginRetryDelay:                    opts.loginRetryDelay,
	}
}

// NewAuthRequestWithContext creates a new authenticated request with the given context.
//
// Authentication is done by the session cookie stored in the client's cookie jar
// (set by RefreshSession). A bearer token is only added if one is cached.
func (c *Client) NewAuthRequestWithContext(
	ctx context.Context,
	method, url string,
	body io.Reader,
) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		log.Err(err).Msg("failed to create request")
		return nil, err
	}
	if creds, err := c.credentialsCache.Get(); err == nil && creds.AccessToken != "" &&
		creds.AccessToken != cookieSessionMarker {
		req.Header.Set("Authorization", "Bearer "+creds.AccessToken)
	}
	req.Header.Set("User-Agent", c.userAgent)
	return req, nil
}

// RefreshSession will refresh the session token and cache new credentials.
//
// It is **important** to call this function before making any authenticated requests.
func (c *Client) RefreshSession(ctx context.Context) (err error) {
	var creds Credentials

	// Check if cache is valid
	cachedCreds, err := c.credentialsCache.Get()
	if err != nil {
		log.Warn().Err(err).Msg("failed to get cached credentials")
	}
	original, err := c.credentialsReader.Read()
	if err != nil {
		log.Err(err).Msg("failed to read credentials")
		return err
	}
	if cachedCreds.Hash != original.Hash() {
		log.Info().Msg("credentials changed, clearing cache")
		err := c.credentialsCache.Invalidate()
		if err != nil {
			log.Warn().Err(err).Msg("failed to invalidate cache, skipping...")
		}
		cachedCreds = CachedCredentials{}
	}

	switch {
	case cachedCreds.SessionToken != "":
		tries := 0
		for {
			creds, err = c.recycleSession(ctx, cachedCreds.SessionToken)
			if err != nil {
				if apiErr, ok := errors.AsType[HTTPError](err); ok {
					if apiErr.Status == http.StatusServiceUnavailable ||
						apiErr.Status == http.StatusGatewayTimeout ||
						apiErr.Status == http.StatusBadGateway {
						log.Err(err).
							Int("tries", tries).
							Msg("failed with server maintenance error, retrying later without increasing tries")
						time.Sleep(c.loginRetryDelay)
						continue
					}
				}
				if tries < c.clearCredentialCacheOnFailureAfter {
					log.Err(err).
						Int("tries", tries).
						Dur("delay", c.loginRetryDelay).
						Msg("failed to refresh token from cache, retrying later")
					tries++
					time.Sleep(c.loginRetryDelay)
					continue
				}
				log.Err(err).
					Msg("failed to refresh token from cache, will use provided credentials")
				if err := notifier.NotifyLoginFailed(ctx, err); err != nil {
					log.Err(err).Msg("notify failed")
				}
				if err := c.credentialsCache.Invalidate(); err != nil {
					log.Err(err).Msg("failed to invalidate cache")
				}
				creds, err = c.initSession(ctx)
			}
			break
		}
	default:
		creds, err = c.initSession(ctx)
	}
	if err != nil {
		log.Err(err).Msg("failed to login")
		return err
	}
	log.Info().Msg("login successful and token refreshed")

	if err := c.credentialsCache.Set(creds); err != nil {
		log.Err(err).Msg("failed to cache credentials")
	}
	return nil
}

func (c *Client) initSession(ctx context.Context) (Credentials, error) {
	log.Info().Msg("initial login")
	creds, err := c.credentialsReader.Read()
	if err != nil {
		log.Err(err).Msg("failed to read credentials")
		return Credentials{}, err
	}
	if creds.SessionToken != "" {
		if err := c.credentialsCache.Init(creds.Hash()); err != nil {
			log.Err(err).Msg("failed to cache credentials")
		}
		return c.recycleSession(ctx, creds.SessionToken)
	}
	return Credentials{}, fmt.Errorf("no credentials provided")
}

// GetUser will fetch the user for the given channelID.
func (c *Client) GetUser(ctx context.Context, channelID string) (GetUserResponse, error) {
	u, err := url.Parse(userURL)
	if err != nil {
		panic(err)
	}
	q := u.Query()
	q.Set("username", channelID)
	u.RawQuery = q.Encode()

	req, err := c.NewAuthRequestWithContext(
		ctx,
		http.MethodGet,
		u.String(),
		nil,
	)
	if err != nil {
		log.Err(err).Msg("failed to create request")
		return GetUserResponse{}, err
	}

	log := log.With().
		Str("method", "GET").
		Stringer("url", u).
		Str("channelID", channelID).
		Logger()

	res, err := c.Do(req)
	if err != nil {
		log.Err(err).Msg("failed to get user")
		return GetUserResponse{}, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Err(err).Msg("failed to read body")
		return GetUserResponse{}, err
	}

	if res.StatusCode != http.StatusOK {
		err := fmt.Errorf("unexpected status code: %d", res.StatusCode)
		log.Err(err).
			Str("response", string(body)).
			Int("status", res.StatusCode).
			Msg("unexpected status code")
		if res.StatusCode >= http.StatusInternalServerError {
			return GetUserResponse{}, HTTPError{
				Status: res.StatusCode,
				Body:   string(body),
				Method: req.Method,
				URL:    req.URL.String(),
			}
		}
		return GetUserResponse{}, err
	}

	if err := mapMaintenanceToHTTPError(req.URL.String(), req.Method, string(body)); err != nil {
		return GetUserResponse{}, err
	}

	var parsed GetUserResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		log.Err(err).
			Str("raw_message", string(body)).
			Msg("failed to decode JSON")
		return GetUserResponse{}, fmt.Errorf("failed to decode GetUser JSON response: %w", err)
	}
	return parsed, err
}

// GetStreams will fetch the streams for the given channelID.
func (c *Client) GetStreams(
	ctx context.Context,
	channelID string,
	passCode string,
) (GetStreamsResponse, error) {
	u, err := url.Parse(streamsWithRoomsURL)
	if err != nil {
		panic(err)
	}
	q := u.Query()
	if channelID != "" {
		q.Set("username", channelID)
	}
	if passCode != "" {
		q.Set("passCode", passCode)
	}
	u.RawQuery = q.Encode()

	req, err := c.NewAuthRequestWithContext(
		ctx,
		http.MethodGet,
		u.String(),
		nil,
	)
	if err != nil {
		log.Err(err).Msg("failed to create request")
		return GetStreamsResponse{}, err
	}

	log := log.With().
		Str("method", "GET").
		Stringer("url", u).
		Str("channelID", channelID).
		Logger()

	res, err := c.Do(req)
	if err != nil {
		log.Err(err).Msg("failed to get streams")
		return GetStreamsResponse{}, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Err(err).Msg("failed to read body")
		return GetStreamsResponse{}, err
	}

	if res.StatusCode != http.StatusOK {
		err := fmt.Errorf("unexpected status code: %d", res.StatusCode)
		log.Err(err).
			Str("response", string(body)).
			Int("status", res.StatusCode).
			Msg("unexpected status code")
		if res.StatusCode >= http.StatusInternalServerError {
			return GetStreamsResponse{}, HTTPError{
				Status: res.StatusCode,
				Body:   string(body),
				Method: req.Method,
				URL:    req.URL.String(),
			}
		}
		return GetStreamsResponse{}, err
	}

	if err := mapMaintenanceToHTTPError(req.URL.String(), req.Method, string(body)); err != nil {
		return GetStreamsResponse{}, err
	}

	var parsed GetStreamsResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		log.Err(err).
			Str("raw_message", string(body)).
			Msg("failed to decode JSON")
		return GetStreamsResponse{}, fmt.Errorf(
			"failed to decode GetStreams JSON response: %w",
			err,
		)
	}
	return parsed, err
}

// recycleSession will login with the given session cookie value.
//
// The cookie is placed in the jar, validated against /auth/me, and, if the server
// rotated it, the new value is returned so it can be cached.
func (c *Client) recycleSession(
	ctx context.Context,
	sessionToken string,
) (Credentials, error) {
	log.Info().Msg("refreshing session")

	apiU, err := url.Parse(apiURL)
	if err != nil {
		panic(err)
	}
	c.Jar.SetCookies(apiU, []*http.Cookie{{
		Name:     sessionCookieName,
		Value:    sessionToken,
		Path:     "/",
		Secure:   true,
		HttpOnly: true,
	}})

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		meURL,
		nil,
	)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	log := log.With().
		Str("method", "GET").
		Str("url", meURL).
		Logger()

	res, err := c.Do(req)
	if err != nil {
		log.Err(err).Msg("failed to refresh session")
		return Credentials{}, err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Err(err).Msg("failed to read body")
		return Credentials{}, err
	}

	if res.StatusCode != http.StatusOK {
		if res.StatusCode == http.StatusUnauthorized {
			log.Error().
				Str("response", string(body)).
				Int("status", res.StatusCode).
				Msg("session cookie rejected (expired, logged out or wrong cookie?)")
			return Credentials{}, UnauthorizedError{Body: string(body)}
		}
		err := fmt.Errorf("unexpected status code: %d", res.StatusCode)
		log.Err(err).
			Str("response", string(body)).
			Int("status", res.StatusCode).
			Msg("unexpected status code")
		if res.StatusCode >= http.StatusInternalServerError {
			return Credentials{}, HTTPError{
				Status: res.StatusCode,
				Body:   string(body),
				Method: req.Method,
				URL:    req.URL.String(),
			}
		}
		return Credentials{}, err
	}

	if err := mapMaintenanceToHTTPError(req.URL.String(), req.Method, string(body)); err != nil {
		return Credentials{}, err
	}

	var me struct {
		User json.RawMessage `json:"user"`
	}
	if err := json.Unmarshal(body, &me); err != nil {
		log.Err(err).
			Str("raw_message", string(body)).
			Msg("failed to decode JSON")
		return Credentials{}, fmt.Errorf("failed to decode /auth/me response: %w", err)
	}
	if len(me.User) == 0 || string(me.User) == "null" {
		return Credentials{}, fmt.Errorf(
			"no user in /auth/me response, session cookie is invalid, please fetch a new %s from your browser cookies",
			sessionCookieName,
		)
	}

	// The server may rotate the cookie. Keep the latest value.
	newSessionToken := sessionToken
	for _, cookie := range res.Cookies() {
		if cookie.Name == sessionCookieName && cookie.Value != "" && cookie.MaxAge >= 0 {
			newSessionToken = cookie.Value
		}
	}

	return Credentials{
		AccessToken:  cookieSessionMarker,
		SessionToken: newSessionToken,
	}, nil
}

// GetStreamPlaybackURL will fetch the playback URL for the given streamID.
func (c *Client) GetStreamPlaybackURL(ctx context.Context, streamID string) (string, error) {
	u, err := url.Parse(fmt.Sprintf(streamPlaybackURL, streamID))
	if err != nil {
		panic(err)
	}
	req, err := c.NewAuthRequestWithContext(
		ctx,
		http.MethodGet,
		u.String(),
		nil,
	)
	if err != nil {
		log.Err(err).Msg("failed to create request")
		return "", err
	}
	req.Header.Set("Accept", "application/json")

	log := log.With().
		Str("method", "GET").
		Stringer("url", u).
		Str("streamID", streamID).
		Logger()

	res, err := c.Do(req)
	if err != nil {
		log.Err(err).Msg("failed to get playback URL")
		return "", err
	}
	defer res.Body.Close()

	body, err := io.ReadAll(res.Body)
	if err != nil {
		log.Err(err).Msg("failed to read body")
		return "", err
	}

	if res.StatusCode != http.StatusOK {
		switch res.StatusCode {
		case http.StatusInternalServerError:
			var errMsg ErrorResponse
			err = json.Unmarshal(body, &errMsg)
			if err != nil {
				// This is not a json message.
				return "", HTTPError{
					Status: res.StatusCode,
					Body:   string(body),
					Method: req.Method,
					URL:    req.URL.String(),
				}
			}
			if errMsg.Message == "Stream not found" {
				// Is a json message.
				return "", ErrStreamNotFound
			}
			return "", HTTPError{
				Status: res.StatusCode,
				Body:   errMsg.Message,
				Method: req.Method,
				URL:    req.URL.String(),
			}

		default:
			err := fmt.Errorf("unexpected status code: %d", res.StatusCode)
			log.Err(err).
				Str("response", string(body)).
				Int("status", res.StatusCode).
				Msg("unexpected status code")
			if res.StatusCode >= http.StatusInternalServerError {
				return "", HTTPError{
					Status: res.StatusCode,
					Body:   string(body),
					Method: req.Method,
					URL:    req.URL.String(),
				}
			}
			return "", err
		}
	}

	if err := mapMaintenanceToHTTPError(req.URL.String(), req.Method, string(body)); err != nil {
		return "", err
	}

	var parsed string
	if err := json.Unmarshal(body, &parsed); err != nil {
		log.Err(err).
			Str("raw_message", string(body)).
			Msg("failed to decode JSON")
		return "", fmt.Errorf(
			"failed to decode login (with user password) response: %w",
			err,
		)
	}
	return parsed, nil
}

// GetPlaylists will fetch the playlists from the given playbackURL.
func (c *Client) GetPlaylists(
	ctx context.Context,
	playbackURL string,
	playlistRetries int,
) ([]Playlist, error) {
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		playbackURL,
		nil,
	)
	if err != nil {
		log.Err(err).Msg("failed to create request")
		return nil, err
	}
	req.Header.Set(
		"Accept",
		"application/x-mpegURL, application/vnd.apple.mpegurl, application/json, text/plain",
	)
	req.Header.Set("Referer", "https://www.withny.fun/")
	req.Header.Set("Origin", "https://www.withny.fun")
	req.Header.Set("User-Agent", c.userAgent)

	log := log.With().
		Str("method", "GET").
		Str("url", playbackURL).
		Logger()

	var respBody io.ReadCloser
	var lastHTTPError HTTPError
	var count int
	for count = 0; count <= playlistRetries; count++ {
		res, err := c.Do(req)
		if err != nil {
			log.Err(err).Msg("failed to get playlists")
			return nil, err
		}

		if res.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(res.Body)
			res.Body.Close()

			if res.StatusCode >= 500 && res.StatusCode < 600 {
				lastHTTPError = HTTPError{
					Status: res.StatusCode,
					Body:   string(body),
					Method: req.Method,
					URL:    req.URL.String(),
				}
				log.Error().
					Str("url", lastHTTPError.URL).
					Int("response.status", lastHTTPError.Status).
					Str("response.body", lastHTTPError.Body).
					Str("method", lastHTTPError.Method).
					Int("count", count).
					Int("playlistRetries", playlistRetries).
					Msg("http error, retrying")
				continue
			}

			log.Error().
				Str("url", req.URL.String()).
				Int("response.status", res.StatusCode).
				Str("response.body", string(body)).
				Str("method", req.Method).
				Msg("http error")
			return nil, HTTPError{
				Status: res.StatusCode,
				Body:   string(body),
				Method: req.Method,
				URL:    req.URL.String(),
			}
		}

		respBody = res.Body
		break
	}
	if count > playlistRetries {
		log.Error().
			Str("url", lastHTTPError.URL).
			Int("response.status", lastHTTPError.Status).
			Str("response.body", lastHTTPError.Body).
			Str("method", req.Method).
			Int("playlistRetries", playlistRetries).
			Msg("giving up after too many http error")
		return nil, lastHTTPError
	}
	defer respBody.Close()

	return ParseM3U8(respBody), nil
}

// RefreshSessionLoop will login to withny and refresh the token when needed.
func (c *Client) RefreshSessionLoop(ctx context.Context, refreshDuration time.Duration) error {
	ticker := time.NewTicker(refreshDuration)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Err(ctx.Err()).
				AnErr("cause", context.Cause(ctx)).
				Msg("context canceled, stopping refresh session loop")
			return ctx.Err()
		case <-ticker.C:
			if err := c.RefreshSession(ctx); err != nil {
				log.Err(err).
					Msg("failed to refresh session to withny, stopping refresh session loop")
				return err
			}
			log.Debug().
				Time("refresh_at", time.Now().Add(refreshDuration)).
				Msg("next refresh scheduled")
			ticker.Reset(refreshDuration)
		}
	}
}

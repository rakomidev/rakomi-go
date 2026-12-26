package rakomi_test

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/rakomidev/rakomi-go"
)

func Example() {
	client, err := rakomi.New(rakomi.Config{
		Issuer:       os.Getenv("RAKOMI_ISSUER"), // e.g. https://api.rakomi.com/t/tn_…
		ClientID:     os.Getenv("RAKOMI_CLIENT_ID"),
		ClientSecret: os.Getenv("RAKOMI_CLIENT_SECRET"), // leave out for a public client
	})
	if err != nil {
		log.Fatal(err)
	}
	const redirectURI = "https://app.example.com/callback"

	// 1. Sign-in: redirect the browser, keep the other three values in the user's session, on the server side.
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		request, err := client.BuildAuthorizationRequest(r.Context(), rakomi.AuthorizationParams{RedirectURI: redirectURI})
		if err != nil {
			http.Error(w, "sign-in is not available", http.StatusBadGateway)
			return
		}
		saveSignIn(w, r, request.State, request.Nonce, request.CodeVerifier)
		http.Redirect(w, r, request.URL, http.StatusFound)
	})

	// 2. Callback: check it, then exchange the code.
	http.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		state, nonce, verifier := takeSignIn(r)
		code, err := client.ValidateCallback(r.Context(), r.URL.Query(), state)
		if err != nil {
			http.Error(w, "sign-in failed", http.StatusBadRequest)
			return
		}
		tokens, err := client.ExchangeCode(r.Context(), rakomi.CodeExchange{
			Code: code, CodeVerifier: verifier, Nonce: nonce, RedirectURI: redirectURI,
		})
		if err != nil {
			http.Error(w, "sign-in failed", http.StatusBadGateway)
			return
		}
		fmt.Fprintln(w, tokens.IDTokenClaims["sub"]) // the user
	})
}

func ExampleClient_RequireAccessToken() {
	client, err := rakomi.New(rakomi.Config{Issuer: os.Getenv("RAKOMI_ISSUER")})
	if err != nil {
		log.Fatal(err)
	}
	protect, err := client.RequireAccessToken(rakomi.AccessTokenChecks{Audience: "https://api.example.com"})
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/me", protect(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, _ := rakomi.AccessTokenFromContext(r.Context())
		fmt.Fprintln(w, token.UserID, token.ClientID)
	})))
}

func ExampleClient_RefreshToken() {
	var client *rakomi.Client // built once with rakomi.New
	refresh := func(ctx context.Context, stored string) (accessToken string, err error) {
		tokens, err := client.RefreshToken(ctx, stored, "")
		switch rakomi.ErrorCode(err) {
		case "":
			saveRefreshToken(tokens.RefreshToken) // first; then use the access token
			return tokens.AccessToken, nil
		case rakomi.CodeNetworkError, rakomi.CodeTemporarilyUnavailable:
			return "", err // the stored token is still good: keep the session, try again later
		}
		return "", err // see "Refresh tokens" in the README
	}
	_ = refresh
}

func saveSignIn(http.ResponseWriter, *http.Request, string, string, string) {}
func takeSignIn(*http.Request) (state, nonce, verifier string)              { return }
func saveRefreshToken(string)                                               {}

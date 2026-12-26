// Package rakomi is the Go client for Rakomi (https://rakomi.com): it signs users in with the authorization code flow and
// PKCE, exchanges, refreshes and revokes tokens, builds the logout URL, and verifies access tokens in an API, also as
// net/http middleware. It uses the standard library only.
//
// Build one Client per issuer and OAuth client with New and share it. The issuer is the issuer of the environment whose
// tokens you accept, exactly as its tokens carry it in iss. There is no default: "https://api.rakomi.com" on its own is
// the issuer of the Rakomi platform, not of your tenant, and its keys never verify your tokens.
//
// Every failure is an *Error with a stable Code; see ErrorCode and the Code constants.
package rakomi

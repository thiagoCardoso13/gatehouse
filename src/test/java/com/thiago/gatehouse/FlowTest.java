package com.thiago.gatehouse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.oauth2.sdk.AuthorizationCodeGrant;
import com.nimbusds.oauth2.sdk.AuthorizationResponse;
import com.nimbusds.oauth2.sdk.ResponseType;
import com.nimbusds.oauth2.sdk.Scope;
import com.nimbusds.oauth2.sdk.TokenRequest;
import com.nimbusds.oauth2.sdk.id.ClientID;
import com.nimbusds.oauth2.sdk.id.Issuer;
import com.nimbusds.oauth2.sdk.id.State;
import com.nimbusds.oauth2.sdk.pkce.CodeChallengeMethod;
import com.nimbusds.oauth2.sdk.pkce.CodeVerifier;
import com.nimbusds.openid.connect.sdk.AuthenticationRequest;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponse;
import com.nimbusds.openid.connect.sdk.OIDCTokenResponseParser;
import com.nimbusds.openid.connect.sdk.UserInfoRequest;
import com.nimbusds.openid.connect.sdk.UserInfoResponse;
import com.nimbusds.openid.connect.sdk.op.OIDCProviderMetadata;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;
import java.net.URI;
import org.junit.jupiter.api.Test;

/** The honest use of the server. */
class FlowTest extends ServerTest {

    @Test
    void anIndependentClientLibraryCompletesTheFlowAndAcceptsTheIdToken() throws Exception {
        var metadata = OIDCProviderMetadata.resolve(new Issuer(ISSUER));
        var client = new ClientID("app");
        var verifier = new CodeVerifier();
        var state = new State();
        var nonce = new Nonce();
        var request = new AuthenticationRequest.Builder(new ResponseType("code"),
                new Scope("openid", "profile", "email", "offline_access"), client, URI.create(APP))
                .endpointURI(metadata.getAuthorizationEndpointURI())
                .state(state).nonce(nonce).codeChallenge(verifier, CodeChallengeMethod.S256).build();

        var page = send(java.net.http.HttpRequest.newBuilder(request.toURI()));
        var answer = decide(signIn(new Visit(sessionCookie(page), page), "alice"), "allow");

        var authorization = AuthorizationResponse.parse(URI.create(location(answer))).toSuccessResponse();
        assertEquals(state, authorization.getState());
        assertEquals(metadata.getIssuer(), authorization.getIssuer());

        var tokenRequest = new TokenRequest(metadata.getTokenEndpointURI(), client,
                new AuthorizationCodeGrant(authorization.getAuthorizationCode(), URI.create(APP), verifier));
        var parsed = OIDCTokenResponseParser.parse(tokenRequest.toHTTPRequest().send());
        assertTrue(parsed.indicatesSuccess(), () -> parsed.toErrorResponse().getErrorObject().toString());
        var tokens = ((OIDCTokenResponse) parsed.toSuccessResponse()).getOIDCTokens();

        var validator = new IDTokenValidator(metadata.getIssuer(), client, JWSAlgorithm.RS256,
                metadata.getJWKSetURI().toURL());
        var claims = validator.validate(tokens.getIDToken(), nonce);

        var userInfo = UserInfoResponse.parse(new UserInfoRequest(metadata.getUserInfoEndpointURI(),
                tokens.getAccessToken()).toHTTPRequest().send()).toSuccessResponse().getUserInfo();
        assertEquals(claims.getSubject(), userInfo.getSubject());
        assertEquals("alice@example.com", userInfo.getEmailAddress());
    }

    @Test
    void refreshingGivesANewPairAndMayNarrowTheScope() {
        var first = tokens();
        var fields = refresh((String) first.get("refresh_token"));
        fields.put("scope", "openid");
        var second = body(token(fields));
        assertEquals("openid", second.get("scope"));
        assertEquals(200, userinfo(second.get("access_token")));
        // the refresh token keeps the original scope
        var third = body(token(refresh((String) second.get("refresh_token"))));
        assertEquals("openid profile email offline_access", third.get("scope"));
    }

    @Test
    void aMachineClientGetsATokenForItselfAndNoRefreshToken() throws Exception {
        var response = post("/token", form(map("grant_type", "client_credentials", "scope", "orders:read")),
                "Authorization", basic("web", SECRET));
        assertEquals(200, response.statusCode(), response.body());
        var tokens = body(response);
        assertNull(tokens.get("refresh_token"));
        assertNull(tokens.get("id_token"));
        assertEquals(401, userinfo(tokens.get("access_token")), "no user behind this token");
        var introspection = body(post("/introspect", form(map("token", (String) tokens.get("access_token"),
                "client_id", "web", "client_secret", SECRET))));
        assertEquals(true, introspection.get("active"));
        assertEquals("orders:read", introspection.get("scope"));
    }

    @Test
    void theScopesDecideWhatIsReturned() throws Exception {
        var parameters = authorization("web", WEB);
        parameters.put("scope", "openid");
        var page = authorize(parameters, null);
        var answer = decide(signIn(new Visit(sessionCookie(page), page), "alice"), "allow");
        assertTrue(location(answer).startsWith(WEB + "&code="), "the registered query string is kept");
        var fields = exchange(query(answer).get("code"));
        fields.remove("client_id");
        fields.put("redirect_uri", WEB);
        var tokens = body(post("/token", form(fields), "Authorization", basic("web", SECRET)));
        assertNull(tokens.get("refresh_token"), "offline_access was not asked for");
        var claims = SignedJWT.parse((String) tokens.get("id_token")).getJWTClaimsSet();
        assertEquals("n-1", claims.getStringClaim("nonce"));
        var info = body(send(to("/userinfo").header("Authorization", "Bearer " + tokens.get("access_token"))));
        assertEquals(claims.getSubject(), info.get("sub"));
        assertFalse(info.containsKey("email"));
        assertFalse(info.containsKey("name"));
    }

    @Test
    void sayingNoSendsBackAnErrorAndNoCode() {
        var answer = decide(signIn(open("app", APP), "alice"), "deny");
        assertEquals("access_denied", query(answer).get("error"));
        assertEquals("xyz", query(answer).get("state"));
        assertNull(query(answer).get("code"));
    }

    @Test
    void someoneAlreadySignedInGoesStraightToConsentUnlessTheClientAsksOtherwise() {
        var signedIn = signIn(open("app", APP), "alice");
        var again = authorize(authorization("other", "https://other.example/callback"), signedIn.cookie());
        assertTrue(again.body().contains("Allow access?"));

        var parameters = authorization("app", APP);
        parameters.put("prompt", "login");
        assertTrue(authorize(parameters, signedIn.cookie()).body().contains("action=/login"));
        parameters.put("prompt", "none");
        assertEquals("consent_required", query(authorize(parameters, signedIn.cookie())).get("error"));
        assertEquals("login_required", query(authorize(parameters, null)).get("error"));
        parameters.remove("prompt");
        parameters.put("max_age", "60");
        assertTrue(authorize(parameters, signedIn.cookie()).body().contains("Allow access?"));
        clock.offset = java.time.Duration.ofSeconds(120);
        assertTrue(authorize(parameters, signedIn.cookie()).body().contains("action=/login"));
    }

    @Test
    void theConsentPageAllowsTheRedirectThatFollowsItsForm() {
        var consent = signIn(open("app", APP), "alice").page();
        String policy = consent.headers().firstValue("content-security-policy").orElse("");
        assertTrue(policy.contains("form-action 'self' https://app.example"), policy);
        assertNotNull(consent.headers().firstValue("set-cookie").orElse(null));
    }
}

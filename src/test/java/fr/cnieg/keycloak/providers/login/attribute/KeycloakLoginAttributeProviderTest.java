package fr.cnieg.keycloak.providers.login.attribute;

import dasniko.testcontainers.keycloak.KeycloakContainer;
import io.restassured.common.mapper.TypeRef;
import io.restassured.http.ContentType;
import io.restassured.response.Response;
import io.restassured.specification.RequestSpecification;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.junit.jupiter.api.*;
import org.subethamail.wiser.Wiser;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Predicate;
import java.util.stream.Collectors;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

@Testcontainers
class KeycloakLoginAttributeProviderTest {
    private static final int SMTP_PORT = 2525;
    private static final String REALM = "testloginattribute";
    private static final String CLIENT_ID = "account-console";
    private static final String OPTIONAL_CLIENT_ID = "optional-password-client";
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    static {
        org.testcontainers.Testcontainers.exposeHostPorts(SMTP_PORT);
    }

    private static final String KEYCLOAK_IMAGE = "quay.io/keycloak/keycloak:"
            + System.getProperty("keycloak.version", "26.8.3");

    @Container
    private static final KeycloakContainer KEYCLOAK_CONTAINER = new KeycloakContainer(KEYCLOAK_IMAGE)
            .withAdminUsername("admin")
            .withAdminPassword("admin")
            .withDefaultProviderClasses()
            .withRealmImportFile("/testloginattribute-realm.json");
    private static KeycloakEventsClient eventsClient;
    private static Wiser smtpServer;

    @BeforeAll
    static void startInfrastructure() {
        smtpServer = new Wiser();
        smtpServer.setPort(SMTP_PORT);
        smtpServer.start();
        eventsClient = new KeycloakEventsClient(KEYCLOAK_CONTAINER, REALM);
    }

    @AfterAll
    static void stopInfrastructure() {
        smtpServer.stop();
    }

    @BeforeEach
    void clearEvents() {
        eventsClient.clearEvents();
    }

    @Test
    void test_should_publish_login_event_for_jane_with_login_name() {
        // Given
        String username = "janedoe";
        String password = "s3cr3t";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        submitLoginForm(session, loginForm, username, password);
        // Then
        KeycloakEvent loginEvent = awaitLoginEvent(username);
        assertNull(loginEvent.error());
        assertEquals(username, loginEvent.details().get("username"));
    }

    @Test
    void test_should_publish_login_event_for_john_with_attribute() {
        // Given
        String attributeValueOfJohnDoe = "SHOULDBEOKFORLOGIN";
        String password = "s3cr3t";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        submitLoginForm(session, loginForm, attributeValueOfJohnDoe, password);
        // Then
        KeycloakEvent loginEvent = awaitLoginEvent(attributeValueOfJohnDoe, "johndoe");
        assertNull(loginEvent.error());
        assertEquals("johndoe", loginEvent.details().get("username"));
    }

    @Test
    void test_should_publish_login_error_for_unknown_attribute() {
        // Given
        String attributeValueOfJaneDoe = "SHOULDBEkoFORLOGIN";
        String password = "s3cr3t";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        submitLoginForm(session, loginForm, attributeValueOfJaneDoe, password);
        // Then
        KeycloakEvent loginError = awaitLoginErrorEvent(attributeValueOfJaneDoe, "user_not_found");
        assertEquals(attributeValueOfJaneDoe, loginError.details().get("username"));
    }

    @Test
    void test_user_bill_should_be_locked_after_two_invalid_attempts_with_attribute() {
        // Given
        String attributeValueOfBillDoe = "SHOULDBEOKFORLOGINTOO";
        String invalidPassword = "fakes3cr3t";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        loginForm = submitLoginForm(session, loginForm, attributeValueOfBillDoe, invalidPassword);
        assertNotNull(loginForm, "Expected to remain on login form after invalid password");
        loginForm = submitLoginForm(session, loginForm, attributeValueOfBillDoe, invalidPassword);
        assertNotNull(loginForm, "Expected to remain on login form after second invalid password");
        submitLoginForm(session, loginForm, attributeValueOfBillDoe, "s3cr3t");
        // Then
        KeycloakEvent lockEvent = awaitLoginErrorEvent(attributeValueOfBillDoe, "user_temporarily_disabled");
        assertEquals(attributeValueOfBillDoe, lockEvent.details().get("username"));
    }

    @Test
    void test_should_publish_reset_event_for_jane_with_login_name() {
        // Given
        String username = "janedoe";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        ResetPasswordForm resetForm = loadResetPasswordForm(session, loginForm.resetPasswordUrl());
        submitResetForm(session, resetForm, username);
        // Then
        KeycloakEvent resetEvent = awaitResetPasswordEvent(username);
        assertNull(resetEvent.error());
    }

    @Test
    void test_should_publish_reset_event_for_john_with_attribute() {
        // Given
        String attributeValueOfJohnDoe = "SHOULDBEOKFORLOGIN";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        ResetPasswordForm resetForm = loadResetPasswordForm(session, loginForm.resetPasswordUrl());
        submitResetForm(session, resetForm, attributeValueOfJohnDoe);
        // Then
        KeycloakEvent resetEvent = awaitResetPasswordEvent(attributeValueOfJohnDoe, "johndoe");
        assertNull(resetEvent.error());
    }

    @Test
    void test_should_publish_reset_error_for_unknown_attribute() {
        // Given
        String attributeValueOfJaneDoe = "SHOULDBEkoFORLOGIN";
        // When
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        ResetPasswordForm resetForm = loadResetPasswordForm(session, loginForm.resetPasswordUrl());
        submitResetForm(session, resetForm, attributeValueOfJaneDoe);
        // Then
        KeycloakEvent resetError = awaitResetPasswordErrorEvent(attributeValueOfJaneDoe, "user_not_found");
        assertEquals(attributeValueOfJaneDoe, resetError.details().get("username"));
    }

    @Test
    void test_one_step_form_forgot_password_does_not_disclose_resolved_username() {
        // Given
        String attributeValueOfJohnDoe = "SHOULDBEOKFORLOGIN";
        // When: fail password on 1-step form, then follow Forgot Password in the same session
        HttpSession session = new HttpSession();
        LoginForm loginForm = loadLoginForm(session);
        LoginForm retryForm = submitLoginForm(session, loginForm, attributeValueOfJohnDoe, "wrongpassword");
        assertNotNull(retryForm, "Expected to remain on login form after invalid password");
        ResetPasswordForm resetForm = loadResetPasswordForm(session, retryForm.resetPasswordUrl());
        // Then: ATTEMPTED_USERNAME prefilled on reset page must not disclose internal username
        assertFalse(resetForm.html().contains("johndoe"), "Reset form must not disclose resolved username");
        assertEquals(attributeValueOfJohnDoe, resetForm.prefilledUsername());
    }

    @Test
    void test_optional_flow_valid_autofilled_password_skips_password_once_form() {
        // Given
        String attributeValue = "SHOULDBEOKOPTVALID";
        // When: submit attribute + valid password on step 1
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        assertTrue(step1.hasUsernameInput(), "Step 1 should render username form");
        Response response = session.postForm(step1.action(), Map.of(
                "username", attributeValue,
                "password", "s3cr3t"
        ));
        // Then: PasswordOnceForm is skipped and login completes immediately via redirect
        assertTrue(isRedirect(response.statusCode()),
                "Expected redirect after valid autofilled password, got status " + response.statusCode());
        KeycloakEvent loginEvent = awaitLoginEvent(attributeValue, "optvaliduser");
        assertNull(loginEvent.error());
    }

    @Test
    void test_optional_flow_empty_password_prompts_password_once_form_without_leaking_username() {
        // Given
        String attributeValue = "SHOULDBEOKOPTVALID";
        // When: submit attribute + empty password on step 1
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        Response step1Response = session.postForm(step1.action(), Map.of(
                "username", attributeValue,
                "password", ""
        ));
        assertEquals(200, step1Response.statusCode(), "Expected PasswordOnceForm challenge after empty password");
        FormPage step2 = FormPage.parse(step1Response.getBody().asString());
        // Then: PasswordOnceForm is shown without error and does not disclose resolved username
        assertTrue(step2.hasPasswordInput(), "Step 2 should render password form");
        assertFalse(step2.hasUsernameInput(), "Step 2 should not render username input");
        assertNull(step2.passwordError(), "Empty password on step 1 must not show invalid password error");
        assertFalse(step2.html().contains("optvaliduser"), "Password form must not disclose resolved username");

        // When: submit valid password on step 2
        Response step2Response = session.postForm(step2.action(), Map.of("password", "s3cr3t"));
        assertTrue(isRedirect(step2Response.statusCode()),
                "Expected redirect after PasswordOnceForm login, got status " + step2Response.statusCode());
        KeycloakEvent loginEvent = awaitLoginEvent(attributeValue, "optvaliduser");
        assertNull(loginEvent.error());
    }

    @Test
    void test_optional_flow_wrong_autofilled_password_falls_through_to_password_once_form() throws InterruptedException {
        // Given
        String attributeValue = "SHOULDBEOKOPTVALID";
        // When: submit attribute + wrong autofilled password on step 1
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        Response step1Response = session.postForm(step1.action(), Map.of(
                "username", attributeValue,
                "password", "wrongautofill"
        ));
        // Then: falls through to PasswordOnceForm with invalid password error while logging INVALID_USER_CREDENTIALS
        assertEquals(200, step1Response.statusCode(), "Expected fallthrough to PasswordOnceForm");
        FormPage step2 = FormPage.parse(step1Response.getBody().asString());
        assertTrue(step2.hasPasswordInput(), "Expected PasswordOnceForm after wrong autofilled password");
        assertFalse(step2.hasUsernameInput(), "Expected PasswordOnceForm without username input");
        assertNotNull(step2.passwordError(), "Expected wrong password error message on PasswordOnceForm");
        assertTrue(step2.passwordError().toLowerCase().contains("invalid"),
                "Expected invalid password error message, got: " + step2.passwordError());
        awaitLoginErrorEvent(attributeValue, "invalid_user_credentials");

        // Wait past quickLoginCheckMilliSeconds (1000ms) so legitimate user can enter correct password on step 2
        Thread.sleep(1100);
        Response step2Response = session.postForm(step2.action(), Map.of("password", "s3cr3t"));
        assertTrue(isRedirect(step2Response.statusCode()),
                "Expected redirect after entering correct password on PasswordOnceForm, got status " + step2Response.statusCode());
        KeycloakEvent loginEvent = awaitLoginEvent(attributeValue, "optvaliduser");
        assertNull(loginEvent.error());
    }

    @Test
    void test_optional_flow_wrong_autofilled_passwords_trigger_brute_force_lockout() {
        // Given: failureFactor is 2
        String attributeValue = "SHOULDBEOKOPTLOCK";
        // When: two wrong autofilled passwords across fresh sessions
        for (int i = 0; i < 2; i++) {
            HttpSession session = new HttpSession();
            FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
            Response resp = session.postForm(step1.action(), Map.of(
                    "username", attributeValue,
                    "password", "wrongpass" + i
            ));
            assertEquals(200, resp.statusCode(), "Expected fallthrough to PasswordOnceForm on wrong autofill");
            FormPage step2 = FormPage.parse(resp.getBody().asString());
            assertTrue(step2.hasPasswordInput(), "Expected PasswordOnceForm on wrong autofill");
        }
        // Wait until async brute-force protector records both failures
        eventsClient.awaitBruteForceDisabled("optlockuser", Duration.ofSeconds(5));

        // Then: third attempt even with valid password must be blocked by brute-force lockout
        HttpSession lockedSession = new HttpSession();
        FormPage step1 = loadFormPage(lockedSession, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        Response lockedResponse = lockedSession.postForm(step1.action(), Map.of(
                "username", attributeValue,
                "password", "s3cr3t"
        ));
        assertEquals(200, lockedResponse.statusCode(), "Locked user must not log in");
        FormPage lockedPage = FormPage.parse(lockedResponse.getBody().asString());
        assertTrue(lockedPage.hasUsernameInput(), "Locked user must stay on username form");
        KeycloakEvent lockEvent = awaitLoginErrorEvent(attributeValue, "user_temporarily_disabled");
        assertEquals(attributeValue, lockEvent.details().get("username"));
    }

    @Test
    void test_optional_flow_disabled_user_cannot_login_with_valid_autofilled_password() {
        // Given
        String attributeValue = "SHOULDBEOKDISABLED";
        // When
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        Response response = session.postForm(step1.action(), Map.of(
                "username", attributeValue,
                "password", "s3cr3t"
        ));
        // Then: blocked on step 1, never advances to PasswordOnceForm or logs in
        assertEquals(200, response.statusCode(), "Disabled user must not be redirected");
        FormPage retryPage = FormPage.parse(response.getBody().asString());
        assertTrue(retryPage.hasUsernameInput(), "Disabled user must remain on username form");
        assertFalse(retryPage.hasPasswordInput(), "Disabled user must not advance to PasswordOnceForm");
        KeycloakEvent disabledEvent = awaitLoginErrorEvent(attributeValue, "user_disabled");
        assertEquals(attributeValue, disabledEvent.details().get("username"));
    }

    @Test
    void test_optional_flow_passwordless_user_is_not_locked_out_by_wrong_passwords() throws InterruptedException {
        // Given: nopassuser has no password credential configured
        String attributeValue = "SHOULDBEOKNOPASS";
        // When: submit 3 wrong passwords on step 1 (exceeding failureFactor=2)
        for (int i = 0; i < 3; i++) {
            HttpSession session = new HttpSession();
            FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
            Response response = session.postForm(step1.action(), Map.of(
                    "username", attributeValue,
                    "password", "wrongpass" + i
            ));
            // PasswordOnceForm is REQUIRED and user has no password -> CREDENTIAL_SETUP_REQUIRED error page (not redirect)
            assertFalse(isRedirect(response.statusCode()), "Passwordless user must not log in with wrong password");
        }
        // Allow any async brute-force tasks to settle if they had been erroneously scheduled
        Thread.sleep(500);
        // Then: brute-force failure count remains 0 and account is not disabled
        Map<String, Object> bruteForceStatus = eventsClient.bruteForceStatus("nopassuser");
        assertEquals(0, ((Number) bruteForceStatus.get("numFailures")).intValue(),
                "Passwordless user must not accrue password brute-force failures");
        assertEquals(Boolean.FALSE, bruteForceStatus.get("disabled"),
                "Passwordless user must not be locked out by bogus password submissions");
    }

    @Test
    void test_optional_flow_reauth_prompt_login_requires_password_again() {
        // Given: user logs in with valid autofilled password to establish an SSO session
        String attributeValue = "SHOULDBEOKOPTVALID";
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        Response loginResponse = session.postForm(step1.action(), Map.of(
                "username", attributeValue,
                "password", "s3cr3t"
        ));
        assertTrue(isRedirect(loginResponse.statusCode()), "Initial login should succeed");

        // When: client forces re-authentication with prompt=login on the same session
        FormPage reauthPage = loadFormPage(session, OPTIONAL_CLIENT_ID, Map.of("prompt", "login"));
        // Then: AttributeUsernamePasswordOptionalForm skips username, and PasswordOnceForm MUST prompt for password
        assertTrue(reauthPage.hasPasswordInput(), "Re-authentication must require password entry");
        assertFalse(reauthPage.hasUsernameInput(), "Re-authentication should skip username form");

        Response reauthResponse = session.postForm(reauthPage.action(), Map.of("password", "s3cr3t"));
        assertTrue(isRedirect(reauthResponse.statusCode()), "Re-authentication should succeed after entering password");
    }

    @Test
    void test_optional_flow_reset_credential_user_chosen_resets_flow_on_back_to_login() {
        // Given: start optional-password login flow, navigate to reset-credentials, submit valid user
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        assertNotNull(step1.resetPasswordUrl(), "Expected reset password link");
        ResetPasswordForm resetForm = loadResetPasswordForm(session, step1.resetPasswordUrl());
        submitResetForm(session, resetForm, "SHOULDBEOKOPTVALID");

        // When: return to the authenticate flow on the same tab/session
        String backToLoginUrl = resetForm.backToLoginUrl();
        assertNotNull(backToLoginUrl, "Expected back-to-login URL on reset password page");
        Response backResponse = followRedirectsIfNeeded(session, session.get(backToLoginUrl, Collections.emptyMap()));
        assertEquals(200, backResponse.statusCode());

        // Then: flow must reset and display the username form instead of skipping straight to PasswordOnceForm
        FormPage backPage = FormPage.parse(backResponse.getBody().asString());
        assertTrue(backPage.hasUsernameInput(),
                "Returning from reset-credentials must reset flow and show username form");
        assertFalse(backPage.hasPasswordInput(),
                "Returning from reset-credentials must not skip straight to PasswordOnceForm");
    }

    @Test
    void test_whitespace_only_username_does_not_resolve_empty_attribute_user() {
        // Given: realm contains emptyattruser with idAttribute = ""
        // When: submit whitespace-only username on optional-password login form
        HttpSession session = new HttpSession();
        FormPage step1 = loadFormPage(session, OPTIONAL_CLIENT_ID, Collections.emptyMap());
        Response response = session.postForm(step1.action(), Map.of(
                "username", "   ",
                "password", "s3cr3t"
        ));
        // Then: must be rejected as user_not_found and stay on username form
        assertEquals(200, response.statusCode());
        FormPage retryPage = FormPage.parse(response.getBody().asString());
        assertTrue(retryPage.hasUsernameInput(), "Whitespace-only username must not resolve empty-attribute user");
        assertFalse(retryPage.hasPasswordInput(), "Whitespace-only username must not advance to PasswordOnceForm");
        awaitLoginErrorEventByErrorOnly("user_not_found");
    }

    private KeycloakEvent awaitLoginEvent(String... usernames) {
        return eventsClient.awaitEvent(event -> isLoginEvent(event)
                && event.error() == null
                && matchesUsernamesIfPresent(event, usernames));
    }

    private KeycloakEvent awaitLoginErrorEvent(String username, String expectedError) {
        return eventsClient.awaitEvent(event -> isLoginEvent(event)
                && Objects.equals(expectedError, event.error())
                && Objects.equals(username, event.details().get("username")));
    }

    private KeycloakEvent awaitLoginErrorEventByErrorOnly(String expectedError) {
        return eventsClient.awaitEvent(event -> isLoginEvent(event)
                && Objects.equals(expectedError, event.error()));
    }

    private KeycloakEvent awaitResetPasswordEvent(String... usernames) {
        return eventsClient.awaitEvent(Duration.ofSeconds(20), event -> isResetPasswordEvent(event)
                && isSuccessfulResetEvent(event)
                && matchesUsernamesIfPresent(event, usernames));
    }

    private boolean isSuccessfulResetEvent(KeycloakEvent event) {
        String error = event.error();
        if (error == null) {
            return true;
        }
        return Objects.equals("email_send_failed", error) || Objects.equals("email_not_sent", error);
    }

    private KeycloakEvent awaitResetPasswordErrorEvent(String username, String expectedError) {
        return eventsClient.awaitEvent(event -> isResetPasswordEvent(event)
                && Objects.equals(expectedError, event.error())
                && Objects.equals(username, event.details().get("username")));
    }

    private boolean isResetPasswordEvent(KeycloakEvent event) {
        return switch (event.type()) {
            case "SEND_RESET_PASSWORD", "RESET_PASSWORD", "SEND_RESET_PASSWORD_ERROR", "RESET_PASSWORD_ERROR" -> true;
            default -> false;
        };
    }

    private boolean isLoginEvent(KeycloakEvent event) {
        return "LOGIN".equals(event.type()) || "LOGIN_ERROR".equals(event.type());
    }

    private boolean matchesUsernamesIfPresent(KeycloakEvent event, String... usernames) {
        String detailUsername = event.details().get("username");
        if (detailUsername == null) {
            return true;
        }
        if (usernames == null || usernames.length == 0) {
            return false;
        }
        for (String username : usernames) {
            if (username != null && Objects.equals(detailUsername, username)) {
                return true;
            }
        }
        return false;
    }

    private LoginForm loadLoginForm(HttpSession session) {
        Response response = loadAuthEndpoint(session, CLIENT_ID, Collections.emptyMap());
        return LoginForm.parse(response.getBody().asString());
    }

    private FormPage loadFormPage(HttpSession session, String clientId, Map<String, String> extraParams) {
        Response response = loadAuthEndpoint(session, clientId, extraParams);
        return FormPage.parse(response.getBody().asString());
    }

    private Response loadAuthEndpoint(HttpSession session, String clientId, Map<String, String> extraParams) {
        PkceParameters pkce = PkceParameters.generate();
        Map<String, String> params = new HashMap<>(Map.of(
                "client_id", clientId,
                "redirect_uri", accountRedirectUri(),
                "response_type", "code",
                "scope", "openid",
                "state", UUID.randomUUID().toString(),
                "nonce", UUID.randomUUID().toString(),
                "code_challenge", pkce.codeChallenge(),
                "code_challenge_method", pkce.codeChallengeMethod()
        ));
        params.putAll(extraParams);
        Response response = session.get(authorizationEndpoint(), params);
        response = followRedirectsIfNeeded(session, response);
        assertEquals(200, response.statusCode(), "Unable to load login page");
        return response;
    }

    private LoginForm submitLoginForm(HttpSession session, LoginForm form, String username, String password) {
        Response response = session.postForm(form.action(), Map.of(
                "username", username,
                "password", password,
                "credentialId", form.credentialId()
        ));
        if (response.statusCode() == 200) {
            return LoginForm.parse(response.getBody().asString());
        }
        if (response.statusCode() == 302 || response.statusCode() == 303) {
            return null;
        }
        fail("Unexpected status code when submitting login form: " + response.statusCode());
        return null;
    }

    private ResetPasswordForm loadResetPasswordForm(HttpSession session, String url) {
        Response response = session.get(url, Collections.emptyMap());
        response = followRedirectsIfNeeded(session, response);
        assertEquals(200, response.statusCode(), "Unable to load reset password form");
        return ResetPasswordForm.parse(response.getBody().asString());
    }

    private void submitResetForm(HttpSession session, ResetPasswordForm form, String username) {
        Response response = session.postForm(form.action(), Map.of("username", username));
        if (response.statusCode() == 200 || response.statusCode() == 302) {
            return;
        }
        fail("Unexpected status code when submitting reset password form: " + response.statusCode());
    }

    private String authorizationEndpoint() {
        return KEYCLOAK_CONTAINER.getAuthServerUrl() + "/realms/" + REALM + "/protocol/openid-connect/auth";
    }

    private String accountRedirectUri() {
        return KEYCLOAK_CONTAINER.getAuthServerUrl() + "/realms/" + REALM + "/account/";
    }

    private static String toAbsoluteUrl(String url) {
        if (url == null || url.isBlank()) {
            return url;
        }
        if (url.startsWith("http://") || url.startsWith("https://")) {
            return url;
        }
        if (!url.startsWith("/")) {
            url = "/" + url;
        }
        return KEYCLOAK_CONTAINER.getAuthServerUrl() + url;
    }

    private static Map<String, String> parseQueryParams(String query) {
        if (query == null || query.isBlank()) {
            return Collections.emptyMap();
        }
        Map<String, String> params = new HashMap<>();
        String[] parts = query.split("&");
        for (String part : parts) {
            if (part.isBlank()) {
                continue;
            }
            int idx = part.indexOf('=');
            String key;
            String value;
            if (idx >= 0) {
                key = part.substring(0, idx);
                value = part.substring(idx + 1);
            } else {
                key = part;
                value = "";
            }
            params.put(urlDecode(key), urlDecode(value));
        }
        return params;
    }

    private static String urlDecode(String value) {
        return URLDecoder.decode(value, StandardCharsets.UTF_8);
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private Response followRedirectsIfNeeded(HttpSession session, Response response) {
        Response current = response;
        int redirectCount = 0;
        while (current != null && isRedirect(current.statusCode())) {
            String location = current.getHeader("Location");
            assertNotNull(location, "Redirect response missing Location header");
            current = session.get(toAbsoluteUrl(location), Collections.emptyMap());
            redirectCount++;
            if (redirectCount > 10) {
                fail("Too many redirects when loading form");
            }
        }
        return current;
    }

    private boolean isRedirect(int statusCode) {
        return statusCode == 301 || statusCode == 302 || statusCode == 303 || statusCode == 307 || statusCode == 308;
    }

    private record KeycloakEvent(String type, String error, Map<String, String> details) {
    }

    private record LoginForm(String action, String resetPasswordUrl, String credentialId) {
        static LoginForm parse(String html) {
            Document document = Jsoup.parse(html);
            Element form = document.getElementById("kc-form-login");
            if (form == null) {
                fail("Login form not found in response");
            }
            Element resetLink = document.getElementById("kc-reset-password");
            if (resetLink == null) {
                resetLink = document.selectFirst("a[href*=reset-credentials]");
            }
            String resetPasswordUrl = resetLink != null ? toAbsoluteUrl(resetLink.attr("href")) : deriveResetPasswordUrl(form);
            if (resetPasswordUrl == null || resetPasswordUrl.isBlank()) {
                fail("Reset password link not found in login page");
            }
            Element credentialInput = form.selectFirst("input[name=credentialId]");
            String credentialId = credentialInput != null ? credentialInput.attr("value") : "";
            return new LoginForm(
                    toAbsoluteUrl(form.attr("action")),
                    resetPasswordUrl,
                    credentialId
            );
        }

        private static String deriveResetPasswordUrl(Element form) {
            String action = form.attr("action");
            if (action == null || action.isBlank()) {
                return null;
            }
            try {
                URI actionUri = URI.create(toAbsoluteUrl(action));
                Map<String, String> params = parseQueryParams(actionUri.getRawQuery());
                String tabId = params.get("tab_id");
                if (tabId == null || tabId.isBlank()) {
                    return null;
                }
                String clientId = params.getOrDefault("client_id", CLIENT_ID);
                String base = KEYCLOAK_CONTAINER.getAuthServerUrl()
                        + "/realms/" + REALM + "/login-actions/reset-credentials";
                return base + "?client_id=" + urlEncode(clientId) + "&tab_id=" + urlEncode(tabId);
            } catch (IllegalArgumentException ex) {
                return null;
            }
        }
    }

    private record FormPage(String action, String html, boolean hasUsernameInput, boolean hasPasswordInput, String resetPasswordUrl, String passwordError) {
        static FormPage parse(String html) {
            Document document = Jsoup.parse(html);
            Element form = document.getElementById("kc-form-login");
            if (form == null) {
                fail("Login form not found in response");
            }
            boolean hasUsername = form.selectFirst("input[name=username]") != null;
            boolean hasPassword = form.selectFirst("input[name=password]") != null;
            Element resetLink = document.getElementById("kc-reset-password");
            if (resetLink == null) {
                resetLink = document.selectFirst("a[href*=reset-credentials]");
            }
            String resetPasswordUrl = resetLink != null ? toAbsoluteUrl(resetLink.attr("href")) : LoginForm.deriveResetPasswordUrl(form);
            Element passwordErrorEl = document.getElementById("input-error-password");
            String passwordError = passwordErrorEl != null ? passwordErrorEl.text().trim() : null;
            return new FormPage(
                    toAbsoluteUrl(form.attr("action")),
                    html,
                    hasUsername,
                    hasPassword,
                    resetPasswordUrl,
                    passwordError
            );
        }
    }

    private record ResetPasswordForm(String action, String html, String prefilledUsername, String backToLoginUrl) {
        static ResetPasswordForm parse(String html) {
            Document document = Jsoup.parse(html);
            Element form = document.getElementById("kc-reset-password-form");
            if (form == null) {
                fail("Reset password form not found in response");
            }
            Element usernameInput = form.selectFirst("input[name=username]");
            String prefilledUsername = usernameInput != null ? usernameInput.attr("value") : "";
            Element backLink = document.selectFirst("a[href*=authenticate]");
            String backToLoginUrl = backLink != null ? toAbsoluteUrl(backLink.attr("href")) : null;
            return new ResetPasswordForm(
                    toAbsoluteUrl(form.attr("action")),
                    html,
                    prefilledUsername,
                    backToLoginUrl
            );
        }
    }

    private static class HttpSession {
        private final Map<String, String> cookies = new HashMap<>();

        Response get(String url, Map<String, ?> queryParams) {
            RequestSpecification specification = given()
                    .redirects().follow(false)
                    .cookies(cookies);
            if (queryParams != null && !queryParams.isEmpty()) {
                specification.queryParams(queryParams);
            }
            Response response = specification.get(url);
            cookies.putAll(response.getCookies());
            return response;
        }

        Response postForm(String url, Map<String, ?> formParams) {
            RequestSpecification specification = given()
                    .redirects().follow(false)
                    .cookies(cookies)
                    .contentType(ContentType.URLENC);
            if (formParams != null && !formParams.isEmpty()) {
                specification.formParams(formParams);
            }
            Response response = specification.post(url);
            cookies.putAll(response.getCookies());
            return response;
        }
    }

    private record PkceParameters(String codeChallenge, String codeChallengeMethod) {
        static PkceParameters generate() {
            byte[] verifierBytes = new byte[32];
            SECURE_RANDOM.nextBytes(verifierBytes);
            String codeVerifier = Base64.getUrlEncoder().withoutPadding().encodeToString(verifierBytes);
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] hashed = digest.digest(codeVerifier.getBytes(StandardCharsets.US_ASCII));
                String codeChallenge = Base64.getUrlEncoder().withoutPadding().encodeToString(hashed);
                return new PkceParameters(codeChallenge, "S256");
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 algorithm not available", e);
            }
        }
    }

    private static class KeycloakEventsClient {
        private final String authServerUrl;
        private final String realm;
        private final String adminUsername;
        private final String adminPassword;

        KeycloakEventsClient(KeycloakContainer container, String realm) {
            this.authServerUrl = container.getAuthServerUrl();
            this.realm = realm;
            this.adminUsername = container.getAdminUsername();
            this.adminPassword = container.getAdminPassword();
        }

        void clearEvents() {
            given()
                    .auth().oauth2(adminAccessToken())
                    .delete(authServerUrl + "/admin/realms/" + realm + "/events")
                    .then()
                    .statusCode(204);
        }

        KeycloakEvent awaitEvent(Predicate<KeycloakEvent> predicate) {
            return awaitEvent(Duration.ofSeconds(5), predicate);
        }

        KeycloakEvent awaitEvent(Duration timeout, Predicate<KeycloakEvent> predicate) {
            long deadline = System.currentTimeMillis() + timeout.toMillis();
            while (System.currentTimeMillis() < deadline) {
                List<KeycloakEvent> events = events();
                for (KeycloakEvent event : events) {
                    if (predicate.test(event)) {
                        return event;
                    }
                }
                try {
                    Thread.sleep(200);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    fail("Interrupted while waiting for Keycloak event");
                }
            }
            fail("No Keycloak event matched predicate before timeout");
            return null;
        }

        private List<KeycloakEvent> events() {
            List<Map<String, Object>> rawEvents = given()
                    .auth().oauth2(adminAccessToken())
                    .get(authServerUrl + "/admin/realms/" + realm + "/events")
                    .then()
                    .statusCode(200)
                    .extract()
                    .as(new TypeRef<>() {
                    });
            return rawEvents.stream()
                    .map(this::toEvent)
                    .collect(Collectors.toList());
        }

        private KeycloakEvent toEvent(Map<String, Object> rawEvent) {
            String type = Objects.toString(rawEvent.get("type"), null);
            String error = Objects.toString(rawEvent.get("error"), null);
            Object details = rawEvent.getOrDefault("details", Collections.emptyMap());
            Map<String, String> stringDetails = Collections.emptyMap();
            if (details instanceof Map<?, ?> mapDetails) {
                stringDetails = mapDetails.entrySet().stream()
                        .collect(Collectors.toMap(entry -> Objects.toString(entry.getKey(), null),
                                entry -> Objects.toString(entry.getValue(), null)));
            }
            return new KeycloakEvent(type, error, stringDetails);
        }

        Map<String, Object> bruteForceStatus(String username) {
            String userId = findUserId(username);
            return given()
                    .auth().oauth2(adminAccessToken())
                    .get(authServerUrl + "/admin/realms/" + realm + "/attack-detection/brute-force/users/" + userId)
                    .then()
                    .statusCode(200)
                    .extract()
                    .as(new TypeRef<>() {
                    });
        }

        void awaitBruteForceDisabled(String username, Duration timeout) {
            long deadline = System.currentTimeMillis() + timeout.toMillis();
            while (System.currentTimeMillis() < deadline) {
                Map<String, Object> status = bruteForceStatus(username);
                if (Boolean.TRUE.equals(status.get("disabled"))) {
                    return;
                }
                try {
                    Thread.sleep(200);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    fail("Interrupted while waiting for brute-force lockout");
                }
            }
            fail("User " + username + " was not locked out by brute force before timeout");
        }

        private String findUserId(String username) {
            List<Map<String, Object>> users = given()
                    .auth().oauth2(adminAccessToken())
                    .queryParam("username", username)
                    .queryParam("exact", true)
                    .get(authServerUrl + "/admin/realms/" + realm + "/users")
                    .then()
                    .statusCode(200)
                    .extract()
                    .as(new TypeRef<>() {
                    });
            if (users.isEmpty()) {
                fail("User not found in realm: " + username);
            }
            return Objects.toString(users.get(0).get("id"), null);
        }

        private String adminAccessToken() {
            return given()
                    .contentType(ContentType.URLENC)
                    .formParam("grant_type", "password")
                    .formParam("client_id", "admin-cli")
                    .formParam("username", adminUsername)
                    .formParam("password", adminPassword)
                    .post(authServerUrl + "/realms/master/protocol/openid-connect/token")
                    .then()
                    .statusCode(200)
                    .extract()
                    .path("access_token");
        }
    }
}

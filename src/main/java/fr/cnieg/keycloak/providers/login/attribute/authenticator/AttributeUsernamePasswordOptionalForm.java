package fr.cnieg.keycloak.providers.login.attribute.authenticator;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.WebAuthnConstants;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.resetcred.ResetCredentialChooseUser;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.events.Errors;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserCredentialModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Collections;

public final class AttributeUsernamePasswordOptionalForm extends AttributeUsernamePasswordForm {

    /**
     * Auth note binding a validated password in this step to the exact user ID it was validated for.
     */
    public static final String PASSWORD_VALIDATED_USER_ID = "ATTRIBUTE_PASSWORD_VALIDATED_USER_ID";
    /**
     * Auth note indicating an optional password submitted in this step was invalid for the given user ID,
     * so {@link PasswordOnceForm} can display the invalid password error on fallthrough.
     */
    public static final String PASSWORD_VALIDATION_FAILED_USER_ID = "ATTRIBUTE_PASSWORD_VALIDATION_FAILED_USER_ID";

    public AttributeUsernamePasswordOptionalForm() {
        super();
    }

    public AttributeUsernamePasswordOptionalForm(KeycloakSession session) {
        super(session);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.removeAuthNote(PASSWORD_VALIDATED_USER_ID);
        authSession.removeAuthNote(PASSWORD_VALIDATION_FAILED_USER_ID);
        if ("true".equals(authSession.getAuthNote(ResetCredentialChooseUser.RESET_CREDENTIAL_USER_CHOSEN))) {
            resetFlow(context);
            return;
        }
        if (context.getUser() != null && !hasLinkedBrokers(context)) {
            // We can skip the form when user is re-authenticating without linked brokers.
            context.success();
            return;
        }
        super.authenticate(context);
    }

    @Override
    public void action(AuthenticationFlowContext context) {
        MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
        if (formData.containsKey("cancel")) {
            context.cancelLogin();
            return;
        }
        if (webauthnAuth != null && webauthnAuth.isPasskeysEnabled()
                && (formData.containsKey(WebAuthnConstants.AUTHENTICATOR_DATA) || formData.containsKey(WebAuthnConstants.ERROR))) {
            webauthnAuth.action(context);
            return;
        }
        if (!validateForm(context, formData)) {
            return;
        }
        UserModel user = context.getUser();
        String validatedUserId = context.getAuthenticationSession().getAuthNote(PASSWORD_VALIDATED_USER_ID);
        if (user != null && user.getId().equals(validatedUserId)) {
            context.success(PasswordCredentialModel.TYPE);
        } else {
            context.success();
        }
    }

    @Override
    public boolean validateUserAndPassword(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        authSession.removeAuthNote(PASSWORD_VALIDATED_USER_ID);
        authSession.removeAuthNote(PASSWORD_VALIDATION_FAILED_USER_ID);
        authSession.removeAuthNote(AuthenticationManager.PASSWORD_VALIDATED);

        UserModel user = getAttributeUser(context, inputData);
        if (user == null) {
            return false;
        }
        // Check brute-force lockout and account enabled status once BEFORE validating password
        // so disabled/locked accounts can never leave password-validated notes on the session
        // and wrong autofilled passwords do not race with async brute-force lockout updates.
        if (!enabledUser(context, user)) {
            return false;
        }
        validateOptionalPassword(context, user, inputData);
        return setAuthenticatedUser(context, user, inputData);
    }

    @Override
    public boolean validatePassword(AuthenticationFlowContext context, UserModel user, MultivaluedMap<String, String> inputData, boolean clearUser) {
        String password = inputData.getFirst(CredentialRepresentation.PASSWORD);
        if (password == null || password.isEmpty()) {
            return true;
        }

        if (isDisabledByBruteForce(context, user)) {
            return false;
        }

        validateOptionalPassword(context, user, inputData);
        return true;
    }

    private void validateOptionalPassword(AuthenticationFlowContext context, UserModel user, MultivaluedMap<String, String> inputData) {
        String password = inputData.getFirst(CredentialRepresentation.PASSWORD);
        if (password == null || password.isEmpty()) {
            return;
        }

        // Do not penalize passwordless/IdP-only accounts with password brute-force failures;
        // run a dummy hash to avoid exposing whether the account has a password credential.
        if (!user.credentialManager().isConfiguredFor(PasswordCredentialModel.TYPE)) {
            AuthenticatorUtils.dummyHash(context);
            return;
        }

        if (user.credentialManager().isValid(UserCredentialModel.password(password))) {
            AuthenticationSessionModel authSession = context.getAuthenticationSession();
            authSession.setAuthNote(PASSWORD_VALIDATED_USER_ID, user.getId());
            authSession.setAuthNote(AuthenticationManager.PASSWORD_VALIDATED, "true");
            return;
        }

        // Fall through to PasswordOnceForm on wrong autofilled password, while still logging
        // the failed attempt, notifying Keycloak's brute-force protector, and surfacing the error on PasswordOnceForm.
        context.getAuthenticationSession().setAuthNote(PASSWORD_VALIDATION_FAILED_USER_ID, user.getId());
        context.getEvent().clone().user(user).error(Errors.INVALID_USER_CREDENTIALS);
        if (context.getRealm().isBruteForceProtected()) {
            BruteForceProtector protector = context.getProtector();
            if (protector != null) {
                protector.failedLogin(
                        context.getRealm(),
                        user,
                        context.getConnection(),
                        context.getUriInfo(),
                        Collections.singleton(PasswordCredentialModel.TYPE)
                );
            }
        }
    }

    @Override
    protected Response challenge(AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
        LoginFormsProvider forms = context.form();

        if (!formData.isEmpty()) forms.setFormData(formData);

        return forms.createLoginUsername();
    }

    @Override
    protected Response createLoginForm(LoginFormsProvider form) {
        return form.createLoginUsername();
    }

    @Override
    protected String getDefaultChallengeMessage(AuthenticationFlowContext context) {
        if (context.getRealm().isLoginWithEmailAllowed())
            return Messages.INVALID_USERNAME_OR_EMAIL;
        return Messages.INVALID_USERNAME;
    }
}

package fr.cnieg.keycloak.providers.login.attribute.authenticator;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.AuthenticationFlowException;
import org.keycloak.authentication.authenticators.broker.AbstractIdpAuthenticator;
import org.keycloak.authentication.authenticators.broker.util.SerializedBrokeredIdentityContext;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ModelDuplicateException;
import org.keycloak.models.UserModel;
import org.keycloak.models.credential.PasswordCredentialModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.services.ServicesLogger;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.BruteForceProtector;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.Collections;
import java.util.Objects;
import java.util.stream.Stream;

import static fr.cnieg.keycloak.AuthenticatorUserModel.getUserModel;
import static org.keycloak.services.validation.Validation.FIELD_USERNAME;

/**
 * Attribute username password form
 */
public class AttributeUsernamePasswordForm extends UsernamePasswordForm {
    /**
     * Attribute key used for check identity
     */
    public static final String ATTRIBUTE_KEY = "login.attribute.key";
    /**
     * Attribute format
     */
    public static final String ATTRIBUTE_REGEX = "login.attribute.regex";

    public AttributeUsernamePasswordForm() {
        super();
    }

    public AttributeUsernamePasswordForm(KeycloakSession session) {
        super(session);
    }

    private UserModel getUserByAttribute(AuthenticationFlowContext context, String userName) {
        return getUserModel(context, userName, ATTRIBUTE_KEY, ATTRIBUTE_REGEX);
    }

    /**
     * @param context   Authentication Flow context
     * @param inputData User inputs
     * @return password checked
     */
    @Override
    public boolean validateUserAndPassword(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        UserModel user = getAttributeUser(context, inputData);
        if (user == null) {
            return false;
        }
        boolean shouldClearUserFromCtxAfterBadPassword = !isUserAlreadySetBeforeUsernamePasswordAuth(context);
        if (!validatePassword(context, user, inputData, shouldClearUserFromCtxAfterBadPassword)) {
            recordBruteForceFailureIfUnresolvedByStandardLookup(context, user, inputData);
            return false;
        }
        if (!validateUser(context, user, inputData)) {
            return false;
        }
        // Only update ATTEMPTED_USERNAME after authentication succeeds so audit LOGIN events
        // record the canonical username without disclosing it to unauthenticated callers on failure.
        context.getAuthenticationSession().setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, user.getUsername());
        return true;
    }

    /**
     * @param context   Authentication Flow context
     * @param inputData User inputs
     * @return password checked
     */
    @Override
    public boolean validateUser(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        UserModel user = getAttributeUser(context, inputData);
        return user != null && validateUser(context, user, inputData);
    }

    protected boolean validateUser(AuthenticationFlowContext context, UserModel user, MultivaluedMap<String, String> inputData) {
        if (!enabledUser(context, user)) {
            return false;
        }
        return setAuthenticatedUser(context, user, inputData);
    }

    protected boolean setAuthenticatedUser(AuthenticationFlowContext context, UserModel user, MultivaluedMap<String, String> inputData) {
        if (!isUserAlreadySetBeforeUsernamePasswordAuth(context)) {
            AuthenticatorUtils.processRememberMe(context, inputData);
        }
        context.setUser(user);
        return true;
    }

    protected boolean hasLinkedBrokers(AuthenticationFlowContext context) {
        KeycloakSession session = context.getSession();
        UserModel user = context.getUser();
        if (user == null) {
            return false;
        }
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        SerializedBrokeredIdentityContext serializedCtx = SerializedBrokeredIdentityContext
                .readFromAuthenticationSession(authSession, AbstractIdpAuthenticator.BROKERED_CONTEXT_NOTE);
        IdentityProviderModel currentIdp = serializedCtx == null
                ? null
                : serializedCtx.deserialize(session, authSession).getIdpConfig();

        try (Stream<FederatedIdentityModel> federatedIdentities = session.users()
                .getFederatedIdentitiesStream(session.getContext().getRealm(), user)) {
            return federatedIdentities
                    .map(fedId -> session.identityProviders().getByAlias(fedId.getIdentityProvider()))
                    .filter(Objects::nonNull)
                    .anyMatch(idp -> currentIdp == null || !Objects.equals(currentIdp.getAlias(), idp.getAlias()));
        }
    }

    private void recordBruteForceFailureIfUnresolvedByStandardLookup(
            AuthenticationFlowContext context,
            UserModel user,
            MultivaluedMap<String, String> inputData) {
        String password = inputData.getFirst(CredentialRepresentation.PASSWORD);
        if (password == null || password.isEmpty()) {
            return;
        }
        if (!context.getRealm().isBruteForceProtected()) {
            return;
        }
        if (AuthenticatorUtils.getDisabledByBruteForceEventError(context, user) != null) {
            return;
        }
        if (AuthenticationManager.lookupUserForBruteForceLog(
                context.getSession(), context.getRealm(), context.getAuthenticationSession()) != null) {
            return;
        }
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

    protected UserModel getAttributeUser(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        if (isUserAlreadySetBeforeUsernamePasswordAuth(context)) {
            // Get user from the authentication context in case he was already set before this authenticator
            UserModel user = context.getUser();
            testInvalidUser(context, user);
            return user;
        } else {
            // Normal login. In this case this authenticator is supposed to establish identity of the user from the provided username
            return getAttributeUserFromForm(context, inputData);
        }
    }

    protected UserModel getAttributeUserFromForm(AuthenticationFlowContext context, MultivaluedMap<String, String> inputData) {
        String username = inputData.getFirst(AuthenticationManager.FORM_USERNAME);
        // remove leading and trailing whitespace before emptiness check
        username = username != null ? username.trim() : null;
        if (username == null || username.isEmpty()) {
            context.getEvent().error(Errors.USER_NOT_FOUND);
            Response challengeResponse = challenge(context, getDefaultChallengeMessage(context), FIELD_USERNAME);
            context.failureChallenge(AuthenticationFlowError.INVALID_USER, challengeResponse);
            return null;
        }

        if (AuthenticatorUtils.isUsernameTooLong(username)) {
            context.getEvent().error(Errors.USER_NOT_FOUND);
            Response challengeResponse = challenge(context, getDefaultChallengeMessage(context), FIELD_USERNAME);
            context.failureChallenge(AuthenticationFlowError.INVALID_USER, challengeResponse);
            return null;
        }

        context.getEvent().detail(Details.USERNAME, username);
        context.getAuthenticationSession().setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, username);

        UserModel user = null;
        try {
            user = KeycloakModelUtils.findUserByNameOrEmail(context.getSession(), context.getRealm(), username);
            if (user == null) {
                user = this.getUserByAttribute(context, username);
            }
        } catch (ModelDuplicateException mde) {
            ServicesLogger.LOGGER.modelDuplicateException(mde);

            // Could happen during federation import
            if (mde.getDuplicateFieldName() != null && mde.getDuplicateFieldName().equals(UserModel.EMAIL)) {
                setDuplicateUserChallenge(context, Errors.EMAIL_IN_USE, Messages.EMAIL_EXISTS, AuthenticationFlowError.INVALID_USER);
            } else {
                setDuplicateUserChallenge(context, Errors.USERNAME_IN_USE, Messages.USERNAME_EXISTS, AuthenticationFlowError.INVALID_USER);
            }
            return user;
        }

        UserModel authenticatedUser = context.getUser();
        boolean userConflict = user != null && authenticatedUser != null && !authenticatedUser.getId().equals(user.getId());
        if (userConflict) {
            throw new AuthenticationFlowException(AuthenticationFlowError.USER_CONFLICT);
        }

        testInvalidUser(context, user);
        return user;
    }
}

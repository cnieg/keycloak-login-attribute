package fr.cnieg.keycloak.providers.login.attribute.authenticator;

import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.browser.PasswordForm;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.services.validation.Validation;
import org.keycloak.sessions.AuthenticationSessionModel;

public class PasswordOnceForm extends PasswordForm {

    public PasswordOnceForm(KeycloakSession session) {
        super(session);
    }

    @Override
    public void authenticate(AuthenticationFlowContext context) {
        AuthenticationSessionModel authSession = context.getAuthenticationSession();
        String validatedUserId = authSession.getAuthNote(AttributeUsernamePasswordOptionalForm.PASSWORD_VALIDATED_USER_ID);
        authSession.removeAuthNote(AttributeUsernamePasswordOptionalForm.PASSWORD_VALIDATED_USER_ID);
        String failedUserId = authSession.getAuthNote(AttributeUsernamePasswordOptionalForm.PASSWORD_VALIDATION_FAILED_USER_ID);
        authSession.removeAuthNote(AttributeUsernamePasswordOptionalForm.PASSWORD_VALIDATION_FAILED_USER_ID);

        UserModel user = context.getUser();
        if (user != null
                && user.getId().equals(validatedUserId)
                && Boolean.parseBoolean(authSession.getAuthNote(AuthenticationManager.PASSWORD_VALIDATED))) {
            context.success();
            return;
        }

        if (user != null && user.getId().equals(failedUserId)) {
            context.form().addError(new FormMessage(Validation.FIELD_PASSWORD, Messages.INVALID_PASSWORD));
        }

        super.authenticate(context);
    }
}

package fr.cnieg.keycloak;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.UserModel;

import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import java.util.stream.Stream;

/**
 * Authenticator User Model
 */
public class AuthenticatorUserModel {

    private static final Logger LOGGER = Logger.getLogger(AuthenticatorUserModel.class);
    private static final int MAX_CACHED_PATTERNS = 64;
    private static final ConcurrentHashMap<String, Pattern> PATTERN_CACHE = new ConcurrentHashMap<>();

    private AuthenticatorUserModel() {
        throw new IllegalStateException("Utility class");
    }

    /**
     * @param context Keycloak context
     * @param userName User chosen
     * @param attributeKey2 Attribute for identify user
     * @param attributeRegex2 Attribute Format
     * @return User Model
     */
    public static UserModel getUserModel(AuthenticationFlowContext context, String userName, String attributeKey2, String attributeRegex2) {
        if (userName == null || userName.isEmpty()) {
            return null;
        }

        AuthenticatorConfigModel authenticatorConfigModel = context.getAuthenticatorConfig();

        if (authenticatorConfigModel != null && authenticatorConfigModel.getConfig() != null) {
            String attributeKey = authenticatorConfigModel.getConfig().get(attributeKey2);
            String attributeRegex = authenticatorConfigModel.getConfig().get(attributeRegex2);
            if (attributeKey == null || attributeKey.isBlank() || attributeRegex == null || attributeRegex.isBlank()) {
                return null;
            }
            Pattern pattern = getCompiledPattern(attributeRegex);
            if (pattern != null && pattern.matcher(userName).matches()) {
                try (Stream<UserModel> users = context.getSession().users()
                        .searchForUserByUserAttributeStream(context.getRealm(), attributeKey, userName)) {
                    List<UserModel> result = users.limit(2).toList();
                    if (result.size() == 1) {
                        return result.get(0);
                    }
                }
            }
        }
        return null;
    }

    private static Pattern getCompiledPattern(String regex) {
        Pattern cached = PATTERN_CACHE.get(regex);
        if (cached != null) {
            return cached;
        }
        try {
            Pattern compiled = Pattern.compile(regex);
            if (PATTERN_CACHE.size() < MAX_CACHED_PATTERNS) {
                PATTERN_CACHE.putIfAbsent(regex, compiled);
            }
            return compiled;
        } catch (PatternSyntaxException ex) {
            LOGGER.warnf(ex, "Invalid regular expression configured for attribute login: %s", regex);
            return null;
        }
    }
}

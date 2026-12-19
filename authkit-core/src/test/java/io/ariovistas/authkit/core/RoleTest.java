package io.ariovistas.authkit.core;

import static org.assertj.core.api.Assertions.assertThat;

import io.ariovistas.authkit.core.Role.Permission;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** Plan T15.1: the role/permission matrix denies by default. */
class RoleTest {

    @ParameterizedTest
    @EnumSource(Permission.class)
    void plainUsersCanDoNoAdministration(Permission permission) {
        assertThat(Role.allows(List.of("USER"), permission)).isFalse();
    }

    @ParameterizedTest
    @EnumSource(Permission.class)
    void auditorsOnlyReadTheAuditTrail(Permission permission) {
        Set<Permission> allowed = EnumSet.of(Permission.VIEW_CONSOLE, Permission.READ_AUDIT, Permission.EXPORT_AUDIT);
        assertThat(Role.allows(List.of("USER", "AUDITOR"), permission)).isEqualTo(allowed.contains(permission));
    }

    @ParameterizedTest
    @EnumSource(Permission.class)
    void administratorsHoldEveryPermission(Permission permission) {
        assertThat(Role.allows(List.of("ROLE_USER", "ROLE_ADMIN"), permission)).isTrue();
    }

    @org.junit.jupiter.api.Test
    void unknownRoleNamesGrantNothing() {
        assertThat(Role.allows(List.of("SUPERUSER", "root", ""), Permission.VIEW_CONSOLE)).isFalse();
        assertThat(Role.parse("role_admin")).contains(Role.ADMIN);
        assertThat(Role.parse(null)).isEmpty();
    }
}

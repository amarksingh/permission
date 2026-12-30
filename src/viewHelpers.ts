export interface PermissionViewHelpers {
    roles: string[];
    permissions: string[];
    hasRole(roles: string | string[]): boolean;
    hasAnyRole(roles: string | string[]): boolean;
    hasAllRoles(roles: string | string[]): boolean;
    hasPermission(permissions: string | string[]): boolean;
    hasAnyPermission(permissions: string | string[]): boolean;
    hasAllPermissions(permissions: string | string[]): boolean;
    can(permission: string): boolean;
    cannot(permission: string): boolean;
}

function normalizeList(input: string | string[]): string[] {
    return Array.isArray(input) ? input : String(input).split('|');
}

/**
 * Preload a user's roles and permissions into synchronous view helpers
 * compatible with EJS, Pug, Handlebars, Twig, and Nunjucks templates.
 *
 * @param user - Authenticated user instance (with HasRoles) or null
 * @param guard - Optional guard name
 */
export async function createViewHelpers(user: any, guard?: string): Promise<PermissionViewHelpers> {
    const roles: string[] =
        user && typeof user.getRoleNames === 'function' ? await user.getRoleNames(guard) : [];
    const permRecords: { name: string }[] =
        user && typeof user.getAllPermissions === 'function' ? await user.getAllPermissions(guard) : [];
    const permissions = permRecords.map((p) => p.name);

    const roleSet = new Set(roles);
    const permSet = new Set(permissions);

    const hasRole = (input: string | string[]): boolean => normalizeList(input).some((r) => roleSet.has(r));
    const hasAllRoles = (input: string | string[]): boolean => normalizeList(input).every((r) => roleSet.has(r));
    const hasPermission = (input: string | string[]): boolean => normalizeList(input).some((p) => permSet.has(p));
    const hasAllPermissions = (input: string | string[]): boolean => normalizeList(input).every((p) => permSet.has(p));

    return {
        roles,
        permissions,
        hasRole,
        hasAnyRole: hasRole,
        hasAllRoles,
        hasPermission,
        hasAnyPermission: hasPermission,
        hasAllPermissions,
        can: (permission: string) => permSet.has(permission),
        cannot: (permission: string) => !permSet.has(permission),
    };
}

export default createViewHelpers;

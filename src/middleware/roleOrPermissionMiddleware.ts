import UnauthorizedException from '../exceptions/unauthorizedException';

/**
 * Route middleware enforcing that the authenticated user has any of the given roles OR permissions.
 * Usage: `route.delete('/posts/:id', ...).middleware('role_or_permission:admin|delete-posts')`
 */
class RoleOrPermissionMiddleware {
    public $rolesOrPermissions: string[];
    public $guard?: string;

    constructor(rolesOrPermissions: string | string[], guard?: string) {
        this.$rolesOrPermissions = Array.isArray(rolesOrPermissions)
            ? rolesOrPermissions
            : String(rolesOrPermissions).split('|');
        this.$guard = guard;
    }

    /**
     * Build a middleware string (`role_or_permission:admin|edit-posts,api`) for route registration.
     */
    public static using(rolesOrPermissions: string | string[], guard?: string): string {
        const list = Array.isArray(rolesOrPermissions) ? rolesOrPermissions.join('|') : rolesOrPermissions;
        return guard ? `role_or_permission:${list},${guard}` : `role_or_permission:${list}`;
    }

    public async handle({ request, next }: { request: any; next: () => any }): Promise<any> {
        const authGuard = request?.auth ? request.auth.guard(this.$guard) : null;
        const user = authGuard ? await authGuard.user() : null;

        if (!user) {
            throw UnauthorizedException.notLoggedIn();
        }

        const hasRole =
            typeof user.hasAnyRole === 'function' && (await user.hasAnyRole(this.$rolesOrPermissions, this.$guard));
        const hasPerm =
            typeof user.hasAnyPermission === 'function' &&
            (await user.hasAnyPermission(this.$rolesOrPermissions, this.$guard));

        if (!hasRole && !hasPerm) {
            throw UnauthorizedException.forRolesOrPermissions(this.$rolesOrPermissions);
        }

        return next();
    }
}

export default RoleOrPermissionMiddleware;

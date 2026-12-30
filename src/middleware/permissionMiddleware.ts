import UnauthorizedException from '../exceptions/unauthorizedException';

/**
 * Route middleware enforcing that the authenticated user has at least one of the required permissions.
 * Usage: `route.post('/posts', ...).middleware('permission:create-posts|edit-posts')`
 */
class PermissionMiddleware {
    public $permissions: string[];
    public $guard?: string;

    constructor(permissions: string | string[], guard?: string) {
        this.$permissions = Array.isArray(permissions) ? permissions : String(permissions).split('|');
        this.$guard = guard;
    }

    /**
     * Build a middleware string (`permission:edit-posts|publish-posts,api`) for route registration.
     */
    public static using(permissions: string | string[], guard?: string): string {
        const list = Array.isArray(permissions) ? permissions.join('|') : permissions;
        return guard ? `permission:${list},${guard}` : `permission:${list}`;
    }

    public async handle({ request, next }: { request: any; next: () => any }): Promise<any> {
        const authGuard = request?.auth ? request.auth.guard(this.$guard) : null;
        const user = authGuard ? await authGuard.user() : null;

        if (!user) {
            throw UnauthorizedException.notLoggedIn();
        }

        if (
            typeof user.hasAnyPermission !== 'function' ||
            !(await user.hasAnyPermission(this.$permissions, this.$guard))
        ) {
            throw UnauthorizedException.forPermissions(this.$permissions);
        }

        return next();
    }
}

export default PermissionMiddleware;

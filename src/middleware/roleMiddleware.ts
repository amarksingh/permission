import UnauthorizedException from '../exceptions/unauthorizedException';

/**
 * Route middleware enforcing that the authenticated user has at least one of the required roles.
 * Usage: `route.get('/admin', ...).middleware('role:admin|editor')`
 */
class RoleMiddleware {
    public $roles: string[];
    public $guard?: string;

    constructor(roles: string | string[], guard?: string) {
        this.$roles = Array.isArray(roles) ? roles : String(roles).split('|');
        this.$guard = guard;
    }

    /**
     * Build a middleware string (`role:admin|editor,api`) for route registration.
     */
    public static using(roles: string | string[], guard?: string): string {
        const list = Array.isArray(roles) ? roles.join('|') : roles;
        return guard ? `role:${list},${guard}` : `role:${list}`;
    }

    public async handle({ request, next }: { request: any; next: () => any }): Promise<any> {
        const authGuard = request?.auth ? request.auth.guard(this.$guard) : null;
        const user = authGuard ? await authGuard.user() : null;

        if (!user) {
            throw UnauthorizedException.notLoggedIn();
        }

        if (typeof user.hasAnyRole !== 'function' || !(await user.hasAnyRole(this.$roles, this.$guard))) {
            throw UnauthorizedException.forRoles(this.$roles);
        }

        return next();
    }
}

export default RoleMiddleware;

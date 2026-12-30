import { requirePermissionConfig } from '../exceptions/permissionConfigNotFound';

/**
 * Middleware that dynamically attaches authorization and RBAC helpers
 * (`can`, `cannot`, `canAny`, `hasRole`, `hasAnyRole`, `hasAllRoles`,
 * `hasPermission`, `hasAnyPermission`, `hasAllPermissions`) onto `request.auth`
 * (which is also exposed as `helpers.auth` in views).
 *
 * Rejects the request with `PermissionConfigNotFound` if `config/permission`
 * has not been published yet.
 */
class StartPermission {
    protected $gate: any;

    constructor(gate: any = null) {
        this.$gate = gate;
    }

    public async handle({ request, next }: { request: any; next: () => any }): Promise<any> {
        const container =
            this.$gate && typeof this.$gate.make === 'function'
                ? this.$gate
                : request?.app && typeof request.app.make === 'function'
                ? request.app
                : null;

        if (container && container['config']?.get) {
            requirePermissionConfig(container['config'].get('permission'));
        }

        const gate = container ? container.make('gate') : this.$gate || request?.gate || null;
        if (request?.auth) {
            StartPermission.attachToAuth(request.auth, gate);
        }
        return next();
    }

    /**
     * Dynamically bind Gate & RBAC helper methods onto an Auth request object.
     */
    public static attachToAuth(auth: any, gate: any = null): void {
        const getUser = async (guard?: string) => {
            if (typeof auth.guard === 'function') {
                return await auth.guard(guard).user();
            }
            return null;
        };

        auth.can = async (ability: string, ...args: any[]): Promise<boolean> => {
            const user = await getUser();
            if (gate) {
                return gate.forUser(user).allows(ability, ...args);
            }
            if (user && typeof user.can === 'function') {
                return user.can(ability, ...args);
            }
            return false;
        };

        auth.cannot = async (ability: string, ...args: any[]): Promise<boolean> => {
            return !(await auth.can(ability, ...args));
        };

        auth.canAny = async (abilities: string[], ...args: any[]): Promise<boolean> => {
            const user = await getUser();
            if (gate) {
                return gate.forUser(user).any(abilities, ...args);
            }
            if (user && typeof user.canAny === 'function') {
                return user.canAny(abilities, ...args);
            }
            return false;
        };

        auth.hasRole = async (roles: string | string[], guard?: string): Promise<boolean> => {
            const user = await getUser(guard);
            return Boolean(user && typeof user.hasRole === 'function' && (await user.hasRole(roles, guard)));
        };

        auth.unlessRole = async (roles: string | string[], guard?: string): Promise<boolean> => {
            return !(await auth.hasRole(roles, guard));
        };

        auth.hasAnyRole = async (roles: string | string[], guard?: string): Promise<boolean> => {
            const user = await getUser(guard);
            return Boolean(user && typeof user.hasAnyRole === 'function' && (await user.hasAnyRole(roles, guard)));
        };

        auth.hasAllRoles = async (roles: string | string[], guard?: string): Promise<boolean> => {
            const user = await getUser(guard);
            return Boolean(user && typeof user.hasAllRoles === 'function' && (await user.hasAllRoles(roles, guard)));
        };

        auth.hasPermission = async (permission: string, guard?: string): Promise<boolean> => {
            const user = await getUser(guard);
            return Boolean(
                user && typeof user.hasPermissionTo === 'function' && (await user.hasPermissionTo(permission, guard))
            );
        };

        auth.hasAnyPermission = async (permissions: string | string[], guard?: string): Promise<boolean> => {
            const user = await getUser(guard);
            return Boolean(
                user &&
                    typeof user.hasAnyPermission === 'function' &&
                    (await user.hasAnyPermission(permissions, guard))
            );
        };

        auth.hasAllPermissions = async (permissions: string | string[], guard?: string): Promise<boolean> => {
            const user = await getUser(guard);
            return Boolean(
                user &&
                    typeof user.hasAllPermissions === 'function' &&
                    (await user.hasAllPermissions(permissions, guard))
            );
        };
    }
}

export default StartPermission;

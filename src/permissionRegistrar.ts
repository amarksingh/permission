import type { PermissionRecord, PermissionStore, RoleRecord } from './models/permission';
import WildcardPermission from './wildcardPermission';
import Guard from './guard';
import type { PermissionConfig } from './exceptions/permissionConfigNotFound';

/**
 * In-memory PermissionStore implementation supporting optional multi-tenant team scoping.
 */
export class InMemoryPermissionStore implements PermissionStore {
    private nextPermId = 1;
    private nextRoleId = 1;
    private permissions: PermissionRecord[] = [];
    private roles: RoleRecord[] = [];
    private rolePerms = new Map<string, Set<string>>();
    private modelRoles = new Map<string, Set<string>>();
    private modelPerms = new Map<string, Set<string>>();

    private scopeKey(modelType: string, modelId: number | string, teamId?: number | string | null): string {
        return teamId !== null && teamId !== undefined ? `${modelType}:${modelId}:${teamId}` : `${modelType}:${modelId}`;
    }

    public async allPermissions(): Promise<PermissionRecord[]> {
        return [...this.permissions];
    }

    public async createPermission(name: string, guardName: string): Promise<PermissionRecord> {
        const record: PermissionRecord = { id: this.nextPermId++, name, guard_name: guardName };
        this.permissions.push(record);
        return record;
    }

    public async allRoles(teamId: number | string | null = null): Promise<RoleRecord[]> {
        if (teamId !== null && teamId !== undefined) {
            return this.roles.filter((r) => String(r.team_id) === String(teamId));
        }
        return [...this.roles];
    }

    public async createRole(
        name: string,
        guardName: string,
        teamId: number | string | null = null
    ): Promise<RoleRecord> {
        const record: RoleRecord = { id: this.nextRoleId++, name, guard_name: guardName, team_id: teamId };
        this.roles.push(record);
        return record;
    }

    public async getRolePermissions(roleId: number | string): Promise<PermissionRecord[]> {
        const ids = this.rolePerms.get(String(roleId)) || new Set();
        return this.permissions.filter((p) => ids.has(String(p.id)));
    }

    public async attachPermissionToRole(roleId: number | string, permissionId: number | string): Promise<void> {
        const key = String(roleId);
        if (!this.rolePerms.has(key)) this.rolePerms.set(key, new Set());
        this.rolePerms.get(key)!.add(String(permissionId));
    }

    public async detachPermissionFromRole(roleId: number | string, permissionId: number | string): Promise<void> {
        this.rolePerms.get(String(roleId))?.delete(String(permissionId));
    }

    public async getModelRoles(
        modelType: string,
        modelId: number | string,
        teamId: number | string | null = null
    ): Promise<RoleRecord[]> {
        const ids = this.modelRoles.get(this.scopeKey(modelType, modelId, teamId)) || new Set();
        return this.roles.filter((r) => ids.has(String(r.id)));
    }

    public async attachRoleToModel(
        modelType: string,
        modelId: number | string,
        roleId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        const key = this.scopeKey(modelType, modelId, teamId);
        if (!this.modelRoles.has(key)) this.modelRoles.set(key, new Set());
        this.modelRoles.get(key)!.add(String(roleId));
    }

    public async detachRoleFromModel(
        modelType: string,
        modelId: number | string,
        roleId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        this.modelRoles.get(this.scopeKey(modelType, modelId, teamId))?.delete(String(roleId));
    }

    public async getModelPermissions(
        modelType: string,
        modelId: number | string,
        teamId: number | string | null = null
    ): Promise<PermissionRecord[]> {
        const ids = this.modelPerms.get(this.scopeKey(modelType, modelId, teamId)) || new Set();
        return this.permissions.filter((p) => ids.has(String(p.id)));
    }

    public async attachPermissionToModel(
        modelType: string,
        modelId: number | string,
        permissionId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        const key = this.scopeKey(modelType, modelId, teamId);
        if (!this.modelPerms.has(key)) this.modelPerms.set(key, new Set());
        this.modelPerms.get(key)!.add(String(permissionId));
    }

    public async detachPermissionFromModel(
        modelType: string,
        modelId: number | string,
        permissionId: number | string,
        teamId: number | string | null = null
    ): Promise<void> {
        this.modelPerms.get(this.scopeKey(modelType, modelId, teamId))?.delete(String(permissionId));
    }
}

/**
 * Class PermissionRegistrar — caches roles & permissions, manages teams/wildcards, and hooks into @ostro/auth Gate.
 */
class PermissionRegistrar {
    public cacheKey: string;
    public cacheExpirationMinutes: number;
    public teams: boolean;
    public enableWildcardPermission: boolean;
    public eventsEnabled: boolean;

    protected $store: PermissionStore;
    protected $cache: any;
    protected $events: any = null;
    protected $defaultGuard: string = '';
    protected $teamId: number | string | null = null;
    protected $permissions: PermissionRecord[] | null = null;
    protected $roles: RoleRecord[] | null = null;

    constructor(
        store: PermissionStore = new InMemoryPermissionStore(),
        cache: any = null,
        config?: Partial<PermissionConfig>,
        events: any = null
    ) {
        this.$store = store;
        this.$cache = cache;
        this.$events = events;
        this.$defaultGuard = config?.default_guard || '';
        this.cacheKey = config?.cache?.key || 'ostro.permission.cache';
        this.cacheExpirationMinutes = config?.cache?.expiration_time ?? 60 * 24;
        this.teams = Boolean(config?.teams);
        this.enableWildcardPermission = Boolean(config?.enable_wildcard_permission);
        this.eventsEnabled = Boolean(config?.events_enabled);
    }

    public setDefaultGuardName(guard: string): this {
        this.$defaultGuard = guard;
        return this;
    }

    public getDefaultGuardName(): string {
        return this.$defaultGuard || Guard.getDefaultName();
    }

    public setEvents(dispatcher: any): this {
        this.$events = dispatcher;
        return this;
    }

    public dispatchEvent(eventName: string, payload: any): void {
        if (!this.eventsEnabled || !this.$events) {
            return;
        }
        if (typeof this.$events.emit === 'function') {
            this.$events.emit(eventName, payload);
        } else if (typeof this.$events.dispatch === 'function') {
            this.$events.dispatch(eventName, payload);
        }
    }

    public getStore(): PermissionStore {
        return this.$store;
    }

    public setStore(store: PermissionStore): this {
        this.$store = store;
        return this;
    }

    public setPermissionsTeamId(id: number | string | null): this {
        this.$teamId = id;
        this.$roles = null;
        return this;
    }

    public getPermissionsTeamId(): number | string | null {
        return this.$teamId;
    }

    /**
     * Compare a stored permission name against a requested permission (with optional wildcard matching).
     */
    public matchesPermission(stored: string, requested: string): boolean {
        if (this.enableWildcardPermission) {
            return WildcardPermission.implies(stored, requested);
        }
        return stored === requested;
    }

    /**
     * Hook permission checks into Gate.before() so `user.can('edit-posts')` works automatically.
     */
    public registerPermissions(gate: any): boolean {
        if (!gate || typeof gate.before !== 'function') {
            return false;
        }
        gate.before(async (user: any, ability: string) => {
            if (user && typeof user.hasPermissionTo === 'function') {
                const allowed = await user.hasPermissionTo(ability);
                return allowed ? true : null;
            }
            return null;
        });
        return true;
    }

    /**
     * Clear cached permissions and roles.
     */
    public async forgetCachedPermissions(): Promise<boolean> {
        this.$permissions = null;
        this.$roles = null;
        if (this.$cache && typeof this.$cache.forget === 'function') {
            await this.$cache.forget(`${this.cacheKey}.permissions`);
            await this.$cache.forget(`${this.cacheKey}.roles`);
            if (this.$teamId !== null) {
                await this.$cache.forget(`${this.cacheKey}.roles.${this.$teamId}`);
            }
        }
        return true;
    }

    /**
     * Retrieve all permissions (cached when cache driver is available).
     */
    public async getPermissions(): Promise<PermissionRecord[]> {
        if (this.$permissions !== null) {
            return this.$permissions;
        }
        if (this.$cache && typeof this.$cache.remember === 'function') {
            this.$permissions = await this.$cache.remember(
                `${this.cacheKey}.permissions`,
                this.cacheExpirationMinutes,
                () => this.$store.allPermissions()
            );
        } else {
            this.$permissions = await this.$store.allPermissions();
        }
        return this.$permissions!;
    }

    /**
     * Retrieve all roles (scoped to active team when teams are enabled).
     */
    public async getRoles(): Promise<RoleRecord[]> {
        if (this.$roles !== null) {
            return this.$roles;
        }
        const teamId = this.teams ? this.$teamId : null;
        if (this.$cache && typeof this.$cache.remember === 'function') {
            const key = teamId !== null ? `${this.cacheKey}.roles.${teamId}` : `${this.cacheKey}.roles`;
            this.$roles = await this.$cache.remember(key, this.cacheExpirationMinutes, () =>
                this.$store.allRoles(teamId)
            );
        } else {
            this.$roles = await this.$store.allRoles(teamId);
        }
        return this.$roles!;
    }
}

export default PermissionRegistrar;

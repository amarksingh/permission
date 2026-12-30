import Role from '../models/role';
import Permission, { type PermissionRecord, type RoleRecord } from '../models/permission';
import GuardDoesNotMatch from '../exceptions/guardDoesNotMatch';
import Guard from '../guard';
import {
    RoleAttachedEvent,
    RoleDetachedEvent,
    PermissionAttachedEvent,
    PermissionDetachedEvent,
} from '../events/index';

/**
 * Plain trait class for `implement(Authenticatable, HasRoles)` adding
 * Laravel/Spatie-style Roles, Permissions, Multi-Guards, Teams, Wildcards, Events, and Gate `can` / `cannot` helpers.
 */
class HasRoles {
    public $permissionRegistrar?: any;
    public $gate?: any;
    public $guardName?: string | string[];
    public $guard_name?: string | string[];

    public setPermissionRegistrar(registrar: any): this {
        this.$permissionRegistrar = registrar;
        return this;
    }

    public setGate(gate: any): this {
        this.$gate = gate;
        return this;
    }

    public resolvePermissionRegistrar(): any {
        if (this.$permissionRegistrar && typeof this.$permissionRegistrar.getRoles === 'function') {
            return this.$permissionRegistrar;
        }
        const ctor = (this as any).constructor;
        if (ctor && ctor.$permissionRegistrar && typeof ctor.$permissionRegistrar.getRoles === 'function') {
            return ctor.$permissionRegistrar;
        }
        const globalApp = (globalThis as any).app;
        if (typeof globalApp === 'function') {
            return globalApp('permission');
        }
        if (globalApp && typeof globalApp.make === 'function') {
            return globalApp.make('permission');
        }
        return Role.getRegistrar();
    }

    public resolveGate(): any {
        if (this.$gate && typeof this.$gate.forUser === 'function') {
            return this.$gate;
        }
        const ctor = (this as any).constructor;
        if (ctor && ctor.$gate && typeof ctor.$gate.forUser === 'function') {
            return ctor.$gate;
        }
        const globalApp = (globalThis as any).app;
        if (typeof globalApp === 'function') {
            return globalApp('gate');
        }
        if (globalApp && typeof globalApp.make === 'function') {
            return globalApp.make('gate');
        }
        return null;
    }

    public getGuardNames(): string[] {
        const raw = this.$guard_name ?? this.$guardName;
        const fallback = Guard.getDefaultName(this.resolvePermissionRegistrar());
        if (Array.isArray(raw)) {
            return raw.length ? raw : [fallback];
        }
        return [raw || fallback];
    }

    public getGuardName(): string {
        return this.getGuardNames()[0];
    }

    public getModelType(): string {
        return (this as any).constructor?.name || 'User';
    }

    public getModelId(): number | string {
        return (this as any).id;
    }

    public async can(ability: string, ...args: any[]): Promise<boolean> {
        const gate = this.resolveGate();
        if (gate) {
            return gate.forUser(this).allows(ability, ...args);
        }
        return this.hasPermissionTo(ability);
    }

    public async cannot(ability: string, ...args: any[]): Promise<boolean> {
        return !(await this.can(ability, ...args));
    }

    public async canAny(abilities: string[], ...args: any[]): Promise<boolean> {
        const gate = this.resolveGate();
        if (gate) {
            return gate.forUser(this).any(abilities, ...args);
        }
        return this.hasAnyPermission(abilities);
    }

    public async assignRole(...roles: (string | RoleRecord | (string | RoleRecord)[])[]): Promise<this> {
        const registrar = this.resolvePermissionRegistrar();
        const guards = this.getGuardNames();
        const defaultGuard = guards[0];
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const flat = roles.flat();
        const attached: RoleRecord[] = [];
        for (const item of flat) {
            const role = typeof item === 'string' ? await Role.findByName(registrar, item, defaultGuard) : item;
            if (!guards.includes(role.guard_name)) {
                throw GuardDoesNotMatch.create(role.guard_name, guards);
            }
            await registrar.getStore().attachRoleToModel(this.getModelType(), this.getModelId(), role.id, teamId);
            attached.push(role);
        }
        await registrar.forgetCachedPermissions();
        registrar.dispatchEvent(RoleAttachedEvent.eventName, new RoleAttachedEvent(this, attached));
        return this;
    }

    public async removeRole(role: string | RoleRecord): Promise<this> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const target =
            typeof role === 'string' ? await Role.findByName(registrar, role, this.getGuardName()) : role;
        await registrar.getStore().detachRoleFromModel(this.getModelType(), this.getModelId(), target.id, teamId);
        await registrar.forgetCachedPermissions();
        registrar.dispatchEvent(RoleDetachedEvent.eventName, new RoleDetachedEvent(this, target));
        return this;
    }

    public async syncRoles(...roles: (string | RoleRecord | (string | RoleRecord)[])[]): Promise<this> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const current = await registrar.getStore().getModelRoles(this.getModelType(), this.getModelId(), teamId);
        for (const r of current) {
            await registrar.getStore().detachRoleFromModel(this.getModelType(), this.getModelId(), r.id, teamId);
        }
        return this.assignRole(...roles);
    }

    public async givePermissionTo(
        ...permissions: (string | PermissionRecord | (string | PermissionRecord)[])[]
    ): Promise<this> {
        const registrar = this.resolvePermissionRegistrar();
        const guards = this.getGuardNames();
        const defaultGuard = guards[0];
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const flat = permissions.flat();
        const attached: PermissionRecord[] = [];
        for (const item of flat) {
            const perm = typeof item === 'string' ? await Permission.findByName(registrar, item, defaultGuard) : item;
            if (!guards.includes(perm.guard_name)) {
                throw GuardDoesNotMatch.create(perm.guard_name, guards);
            }
            await registrar
                .getStore()
                .attachPermissionToModel(this.getModelType(), this.getModelId(), perm.id, teamId);
            attached.push(perm);
        }
        await registrar.forgetCachedPermissions();
        registrar.dispatchEvent(PermissionAttachedEvent.eventName, new PermissionAttachedEvent(this, attached));
        return this;
    }

    public async revokePermissionTo(permission: string | PermissionRecord): Promise<this> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const target =
            typeof permission === 'string'
                ? await Permission.findByName(registrar, permission, this.getGuardName())
                : permission;
        await registrar
            .getStore()
            .detachPermissionFromModel(this.getModelType(), this.getModelId(), target.id, teamId);
        await registrar.forgetCachedPermissions();
        registrar.dispatchEvent(PermissionDetachedEvent.eventName, new PermissionDetachedEvent(this, target));
        return this;
    }

    public async syncPermissions(
        ...permissions: (string | PermissionRecord | (string | PermissionRecord)[])[]
    ): Promise<this> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const current = await registrar.getStore().getModelPermissions(this.getModelType(), this.getModelId(), teamId);
        for (const p of current) {
            await registrar
                .getStore()
                .detachPermissionFromModel(this.getModelType(), this.getModelId(), p.id, teamId);
        }
        return this.givePermissionTo(...permissions);
    }

    public async getRoleNames(guard?: string): Promise<string[]> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const roles: RoleRecord[] = await registrar
            .getStore()
            .getModelRoles(this.getModelType(), this.getModelId(), teamId);
        const g = guard || this.getGuardName();
        return roles.filter((r) => r.guard_name === g).map((r) => r.name);
    }

    public async hasRole(roles: string | string[], guard?: string): Promise<boolean> {
        const list = typeof roles === 'string' ? roles.split('|') : roles;
        const owned = await this.getRoleNames(guard);
        return list.some((r) => owned.includes(r));
    }

    public async hasAnyRole(roles: string | string[], guard?: string): Promise<boolean> {
        return this.hasRole(roles, guard);
    }

    public async hasAllRoles(roles: string | string[], guard?: string): Promise<boolean> {
        const list = typeof roles === 'string' ? roles.split('|') : roles;
        const owned = await this.getRoleNames(guard);
        return list.every((r) => owned.includes(r));
    }

    public async hasExactRoles(roles: string | string[], guard?: string): Promise<boolean> {
        const list = typeof roles === 'string' ? roles.split('|') : roles;
        const owned = await this.getRoleNames(guard);
        if (list.length !== owned.length) {
            return false;
        }
        return list.every((r) => owned.includes(r));
    }

    public async getDirectPermissions(guard?: string): Promise<PermissionRecord[]> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const perms: PermissionRecord[] = await registrar
            .getStore()
            .getModelPermissions(this.getModelType(), this.getModelId(), teamId);
        const g = guard || this.getGuardName();
        return perms.filter((p) => p.guard_name === g);
    }

    public async getPermissionsViaRoles(guard?: string): Promise<PermissionRecord[]> {
        const registrar = this.resolvePermissionRegistrar();
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const g = guard || this.getGuardName();
        const roles: RoleRecord[] = await registrar
            .getStore()
            .getModelRoles(this.getModelType(), this.getModelId(), teamId);
        const seen = new Map<string, PermissionRecord>();
        for (const r of roles.filter((role) => role.guard_name === g)) {
            const rolePerms: PermissionRecord[] = await registrar.getStore().getRolePermissions(r.id);
            for (const p of rolePerms) {
                if (p.guard_name === g) {
                    seen.set(p.name, p);
                }
            }
        }
        return Array.from(seen.values());
    }

    public async getAllPermissions(guard?: string): Promise<PermissionRecord[]> {
        const direct = await this.getDirectPermissions(guard);
        const viaRoles = await this.getPermissionsViaRoles(guard);
        const seen = new Map<string, PermissionRecord>();
        for (const p of [...direct, ...viaRoles]) {
            seen.set(p.name, p);
        }
        return Array.from(seen.values());
    }

    public async getPermissionNames(guard?: string): Promise<string[]> {
        const all = await this.getAllPermissions(guard);
        return all.map((p) => p.name);
    }

    public async hasPermissionViaRole(permission: string, guard?: string): Promise<boolean> {
        const registrar = this.resolvePermissionRegistrar();
        const viaRoles = await this.getPermissionsViaRoles(guard);
        return viaRoles.some((p) => registrar.matchesPermission(p.name, permission));
    }

    public async hasDirectPermission(permission: string, guard?: string): Promise<boolean> {
        const registrar = this.resolvePermissionRegistrar();
        const direct = await this.getDirectPermissions(guard);
        return direct.some((p) => registrar.matchesPermission(p.name, permission));
    }

    public async hasPermissionTo(permission: string, guard?: string): Promise<boolean> {
        const registrar = this.resolvePermissionRegistrar();
        const all = await this.getAllPermissions(guard);
        return all.some((p) => registrar.matchesPermission(p.name, permission));
    }

    public async checkPermissionTo(permission: string, guard?: string): Promise<boolean> {
        return this.hasPermissionTo(permission, guard);
    }

    public async hasAnyPermission(permissions: string | string[], guard?: string): Promise<boolean> {
        const list = typeof permissions === 'string' ? permissions.split('|') : permissions;
        const registrar = this.resolvePermissionRegistrar();
        const all = await this.getAllPermissions(guard);
        return list.some((req) => all.some((p) => registrar.matchesPermission(p.name, req)));
    }

    public async hasAllPermissions(permissions: string | string[], guard?: string): Promise<boolean> {
        const list = typeof permissions === 'string' ? permissions.split('|') : permissions;
        const registrar = this.resolvePermissionRegistrar();
        const all = await this.getAllPermissions(guard);
        return list.every((req) => all.some((p) => registrar.matchesPermission(p.name, req)));
    }
}

export { HasRoles };
export default HasRoles;

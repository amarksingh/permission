import RoleDoesNotExist from '../exceptions/roleDoesNotExist';
import RoleAlreadyExists from '../exceptions/roleAlreadyExists';
import GuardDoesNotMatch from '../exceptions/guardDoesNotMatch';
import Guard from '../guard';
import Permission, { type PermissionRecord, type RoleRecord } from './permission';

/**
 * Class Role — represents a named role scoped to a guard (and optional team) with attached permissions.
 */
class Role implements RoleRecord {
    public id: number | string;
    public name: string;
    public guard_name: string;
    public team_id?: number | string | null;
    protected $registrar: any;

    constructor(record: RoleRecord, registrar: any) {
        this.id = record.id;
        this.name = record.name;
        this.guard_name = record.guard_name;
        this.team_id = record.team_id ?? null;
        this.$registrar = registrar;
    }

    public static $defaultRegistrar: any = null;

    public static setRegistrar(registrar: any): void {
        Role.$defaultRegistrar = registrar;
    }

    public static getRegistrar(): any {
        return Role.$defaultRegistrar;
    }

    private static resolveArgs(
        first: any,
        second?: any,
        third?: string
    ): { registrar: any; name: string; guardName: string } {
        if (typeof first === 'string') {
            const registrar = Role.$defaultRegistrar;
            return { registrar, name: first, guardName: second || Guard.getDefaultName(registrar) };
        }
        if (first && typeof first === 'object' && typeof first.name === 'string' && !first.getRoles) {
            const registrar = Role.$defaultRegistrar;
            return {
                registrar,
                name: first.name,
                guardName: first.guard_name || Guard.getDefaultName(registrar),
            };
        }
        return { registrar: first, name: second, guardName: third || Guard.getDefaultName(first) };
    }

    public static async findByName(
        registrarOrName: any,
        nameOrGuard?: string,
        guardName?: string
    ): Promise<Role> {
        const { registrar, name, guardName: guard } = Role.resolveArgs(registrarOrName, nameOrGuard, guardName);
        const roles = await registrar.getRoles();
        const found = roles.find((r: RoleRecord) => r.name === name && r.guard_name === guard);
        if (!found) {
            throw RoleDoesNotExist.named(name, guard);
        }
        return new Role(found, registrar);
    }

    public static async findById(
        registrarOrId: any,
        idOrGuard?: number | string,
        guardName?: string
    ): Promise<Role> {
        const isDirect = typeof registrarOrId === 'number' || typeof registrarOrId === 'string';
        const registrar = isDirect ? Role.$defaultRegistrar : registrarOrId;
        const id = isDirect ? registrarOrId : idOrGuard!;
        const guard = isDirect
            ? String(idOrGuard || Guard.getDefaultName(registrar))
            : guardName || Guard.getDefaultName(registrar);
        const roles = await registrar.getRoles();
        const found = roles.find((r: RoleRecord) => String(r.id) === String(id) && r.guard_name === guard);
        if (!found) {
            throw RoleDoesNotExist.withId(id, guard);
        }
        return new Role(found, registrar);
    }

    public static async findOrCreate(
        registrarOrInput: any,
        nameOrGuard?: string,
        guardName?: string
    ): Promise<Role> {
        const { registrar, name, guardName: guard } = Role.resolveArgs(registrarOrInput, nameOrGuard, guardName);
        const roles = await registrar.getRoles();
        const existing = roles.find((r: RoleRecord) => r.name === name && r.guard_name === guard);
        if (existing) {
            return new Role(existing, registrar);
        }
        return Role.create(registrar, name, guard);
    }

    public static async create(
        registrarOrInput: any,
        nameOrGuard?: string,
        guardName?: string
    ): Promise<Role> {
        const { registrar, name, guardName: guard } = Role.resolveArgs(registrarOrInput, nameOrGuard, guardName);
        const roles = await registrar.getRoles();
        const existing = roles.find((r: RoleRecord) => r.name === name && r.guard_name === guard);
        if (existing) {
            throw RoleAlreadyExists.create(name, guard);
        }
        const teamId = registrar.teams ? registrar.getPermissionsTeamId() : null;
        const created = await registrar.getStore().createRole(name, guard, teamId);
        await registrar.forgetCachedPermissions();
        return new Role(created, registrar);
    }

    public async permissions(): Promise<PermissionRecord[]> {
        return this.$registrar.getStore().getRolePermissions(this.id);
    }

    public async givePermissionTo(...permissions: (string | PermissionRecord)[]): Promise<this> {
        const flat = permissions.flat();
        for (const item of flat) {
            const perm =
                typeof item === 'string'
                    ? await Permission.findByName(this.$registrar, item, this.guard_name)
                    : item;
            if (perm.guard_name !== this.guard_name) {
                throw GuardDoesNotMatch.create(perm.guard_name, [this.guard_name]);
            }
            await this.$registrar.getStore().attachPermissionToRole(this.id, perm.id);
        }
        await this.$registrar.forgetCachedPermissions();
        return this;
    }

    public async revokePermissionTo(permission: string | PermissionRecord): Promise<this> {
        const perm =
            typeof permission === 'string'
                ? await Permission.findByName(this.$registrar, permission, this.guard_name)
                : permission;
        await this.$registrar.getStore().detachPermissionFromRole(this.id, perm.id);
        await this.$registrar.forgetCachedPermissions();
        return this;
    }

    public async syncPermissions(...permissions: (string | PermissionRecord)[]): Promise<this> {
        const existing = await this.permissions();
        for (const perm of existing) {
            await this.$registrar.getStore().detachPermissionFromRole(this.id, perm.id);
        }
        return this.givePermissionTo(...permissions);
    }

    public async hasPermissionTo(permission: string | PermissionRecord): Promise<boolean> {
        const name = typeof permission === 'string' ? permission : permission.name;
        const perms = await this.permissions();
        return perms.some(
            (p) => p.guard_name === this.guard_name && this.$registrar.matchesPermission(p.name, name)
        );
    }
}

export default Role;

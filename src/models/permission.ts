import PermissionDoesNotExist from '../exceptions/permissionDoesNotExist';
import PermissionAlreadyExists from '../exceptions/permissionAlreadyExists';
import Guard from '../guard';

export interface PermissionRecord {
    id: number | string;
    name: string;
    guard_name: string;
}

export interface RoleRecord {
    id: number | string;
    name: string;
    guard_name: string;
    team_id?: number | string | null;
}

export interface PermissionStore {
    allPermissions(): Promise<PermissionRecord[]>;
    createPermission(name: string, guardName: string): Promise<PermissionRecord>;
    allRoles(teamId?: number | string | null): Promise<RoleRecord[]>;
    createRole(name: string, guardName: string, teamId?: number | string | null): Promise<RoleRecord>;
    getRolePermissions(roleId: number | string): Promise<PermissionRecord[]>;
    attachPermissionToRole(roleId: number | string, permissionId: number | string): Promise<void>;
    detachPermissionFromRole(roleId: number | string, permissionId: number | string): Promise<void>;
    getModelRoles(modelType: string, modelId: number | string, teamId?: number | string | null): Promise<RoleRecord[]>;
    attachRoleToModel(
        modelType: string,
        modelId: number | string,
        roleId: number | string,
        teamId?: number | string | null
    ): Promise<void>;
    detachRoleFromModel(
        modelType: string,
        modelId: number | string,
        roleId: number | string,
        teamId?: number | string | null
    ): Promise<void>;
    getModelPermissions(
        modelType: string,
        modelId: number | string,
        teamId?: number | string | null
    ): Promise<PermissionRecord[]>;
    attachPermissionToModel(
        modelType: string,
        modelId: number | string,
        permissionId: number | string,
        teamId?: number | string | null
    ): Promise<void>;
    detachPermissionFromModel(
        modelType: string,
        modelId: number | string,
        permissionId: number | string,
        teamId?: number | string | null
    ): Promise<void>;
}

/**
 * Class Permission — represents a named permission scoped to a guard.
 */
class Permission implements PermissionRecord {
    public id: number | string;
    public name: string;
    public guard_name: string;

    constructor(record: PermissionRecord) {
        this.id = record.id;
        this.name = record.name;
        this.guard_name = record.guard_name;
    }

    public static $defaultRegistrar: any = null;

    public static setRegistrar(registrar: any): void {
        Permission.$defaultRegistrar = registrar;
    }

    public static getRegistrar(): any {
        return Permission.$defaultRegistrar;
    }

    private static resolveArgs(
        first: any,
        second?: any,
        third?: string
    ): { registrar: any; name: string; guardName: string } {
        if (typeof first === 'string') {
            const registrar = Permission.$defaultRegistrar;
            return { registrar, name: first, guardName: second || Guard.getDefaultName(registrar) };
        }
        if (first && typeof first === 'object' && typeof first.name === 'string' && !first.getPermissions) {
            const registrar = Permission.$defaultRegistrar;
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
    ): Promise<Permission> {
        const { registrar, name, guardName: guard } = Permission.resolveArgs(registrarOrName, nameOrGuard, guardName);
        const list = await registrar.getPermissions();
        const found = list.find((p: PermissionRecord) => p.name === name && p.guard_name === guard);
        if (!found) {
            throw PermissionDoesNotExist.create(name, guard);
        }
        return new Permission(found);
    }

    public static async findById(
        registrarOrId: any,
        idOrGuard?: number | string,
        guardName?: string
    ): Promise<Permission> {
        const isDirect = typeof registrarOrId === 'number' || typeof registrarOrId === 'string';
        const registrar = isDirect ? Permission.$defaultRegistrar : registrarOrId;
        const id = isDirect ? registrarOrId : idOrGuard!;
        const guard = isDirect
            ? String(idOrGuard || Guard.getDefaultName(registrar))
            : guardName || Guard.getDefaultName(registrar);
        const list = await registrar.getPermissions();
        const found = list.find((p: PermissionRecord) => String(p.id) === String(id) && p.guard_name === guard);
        if (!found) {
            throw PermissionDoesNotExist.withId(id, guard);
        }
        return new Permission(found);
    }

    public static async findOrCreate(
        registrarOrInput: any,
        nameOrGuard?: string,
        guardName?: string
    ): Promise<Permission> {
        const { registrar, name, guardName: guard } = Permission.resolveArgs(registrarOrInput, nameOrGuard, guardName);
        const list = await registrar.getPermissions();
        const existing = list.find((p: PermissionRecord) => p.name === name && p.guard_name === guard);
        if (existing) {
            return new Permission(existing);
        }
        return Permission.create(registrar, name, guard);
    }

    public static async create(
        registrarOrInput: any,
        nameOrGuard?: string,
        guardName?: string
    ): Promise<Permission> {
        const { registrar, name, guardName: guard } = Permission.resolveArgs(registrarOrInput, nameOrGuard, guardName);
        const list = await registrar.getPermissions();
        const existing = list.find((p: PermissionRecord) => p.name === name && p.guard_name === guard);
        if (existing) {
            throw PermissionAlreadyExists.create(name, guard);
        }
        const created = await registrar.getStore().createPermission(name, guard);
        await registrar.forgetCachedPermissions();
        return new Permission(created);
    }
}

export default Permission;

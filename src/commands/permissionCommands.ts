import Role from '../models/role';
import Permission from '../models/permission';
import Guard from '../guard';

/**
 * Assistant console command helpers for managing roles, permissions, and cache.
 */
export class PermissionCommands {
    protected $registrar: any;

    constructor(registrar: any) {
        this.$registrar = registrar;
    }

    /**
     * `permission:create-role <name> [guard]`
     */
    public async createRole(name: string, guardName?: string, permissions: string[] = []): Promise<Role> {
        const guard = guardName || Guard.getDefaultName(this.$registrar);
        const role = await Role.findOrCreate(this.$registrar, name, guard);
        if (permissions.length > 0) {
            for (const p of permissions) {
                await Permission.findOrCreate(this.$registrar, p, guard);
            }
            await role.givePermissionTo(...permissions);
        }
        return role;
    }

    /**
     * `permission:create-permission <name> [guard]`
     */
    public async createPermission(name: string, guardName?: string): Promise<Permission> {
        const guard = guardName || Guard.getDefaultName(this.$registrar);
        return Permission.findOrCreate(this.$registrar, name, guard);
    }

    /**
     * `permission:cache-reset`
     */
    public async cacheReset(): Promise<boolean> {
        return this.$registrar.forgetCachedPermissions();
    }

    /**
     * `permission:show [guard]` — renders an ASCII matrix of roles x permissions.
     */
    public async show(guardName?: string): Promise<string> {
        const guard = guardName || Guard.getDefaultName(this.$registrar);
        const roles = (await this.$registrar.getRoles()).filter((r: any) => r.guard_name === guard);
        const permissions = (await this.$registrar.getPermissions()).filter((p: any) => p.guard_name === guard);

        const header = ['Permission', ...roles.map((r: any) => r.name)].join(' | ');
        const lines: string[] = [`Guard: ${guard}`, header, '-'.repeat(header.length)];

        for (const perm of permissions) {
            const cols: string[] = [perm.name];
            for (const r of roles) {
                const role = new Role(r, this.$registrar);
                cols.push((await role.hasPermissionTo(perm.name)) ? '✓' : '·');
            }
            lines.push(cols.join(' | '));
        }

        return lines.join('\n');
    }
}

export default PermissionCommands;

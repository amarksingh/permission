import Command from '@ostro/console/command';
import PermissionCommands from '../commands/permissionCommands';

/**
 * Assistant CLI command: `permission:create-role <name> [guard] [permissions]`
 */
class CreateRoleCommand extends Command {
    [key: string]: any;

    public get $signature(): string {
        return 'permission:create-role <name> [guard] [permissions]';
    }

    public get $description(): string {
        return 'Create a role and optionally attach pipe-separated permissions';
    }

    constructor(app?: any) {
        super();
        this.$app = app;
    }

    public async handle(): Promise<void> {
        const registrar = this.$app?.['permission'] || (globalThis as any).app?.('permission');
        const name = this.argument('name');
        const guard = this.argument('guard') || undefined;
        const rawPerms = this.argument('permissions');
        const perms = rawPerms ? String(rawPerms).split('|').filter(Boolean) : [];

        const commands = new PermissionCommands(registrar);
        const role = await commands.createRole(name, guard, perms);
        this.info(`Role \`${role.name}\` created for guard \`${role.guard_name}\`.`);
    }
}

export default CreateRoleCommand;

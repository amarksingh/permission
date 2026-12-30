import Command from '@ostro/console/command';
import PermissionCommands from '../commands/permissionCommands';

/**
 * Assistant CLI command: `permission:create-permission <name> [guard]`
 */
class CreatePermissionCommand extends Command {
    [key: string]: any;

    public get $signature(): string {
        return 'permission:create-permission <name> [guard]';
    }

    public get $description(): string {
        return 'Create a permission';
    }

    constructor(app?: any) {
        super();
        this.$app = app;
    }

    public async handle(): Promise<void> {
        const registrar = this.$app?.['permission'] || (globalThis as any).app?.('permission');
        const name = this.argument('name');
        const guard = this.argument('guard') || undefined;

        const commands = new PermissionCommands(registrar);
        const permission = await commands.createPermission(name, guard);
        this.info(`Permission \`${permission.name}\` created for guard \`${permission.guard_name}\`.`);
    }
}

export default CreatePermissionCommand;

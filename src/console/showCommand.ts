import Command from '@ostro/console/command';
import PermissionCommands from '../commands/permissionCommands';

/**
 * Assistant CLI command: `permission:show [guard]`
 */
class ShowCommand extends Command {
    [key: string]: any;

    public get $signature(): string {
        return 'permission:show [guard]';
    }

    public get $description(): string {
        return 'Show a table of roles and permissions per guard';
    }

    constructor(app?: any) {
        super();
        this.$app = app;
    }

    public async handle(): Promise<void> {
        const registrar = this.$app?.['permission'] || (globalThis as any).app?.('permission');
        const guard = this.argument('guard') || undefined;
        const commands = new PermissionCommands(registrar);
        const output = await commands.show(guard);
        this.line(output || 'No roles or permissions found.');
    }
}

export default ShowCommand;

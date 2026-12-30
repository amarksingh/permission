import Command from '@ostro/console/command';
import PermissionCommands from '../commands/permissionCommands';

/**
 * Assistant CLI command: `permission:cache-reset`
 */
class CacheResetCommand extends Command {
    [key: string]: any;

    public get $signature(): string {
        return 'permission:cache-reset';
    }

    public get $description(): string {
        return 'Reset the permission cache';
    }

    constructor(app?: any) {
        super();
        this.$app = app;
    }

    public async handle(): Promise<void> {
        const registrar = this.$app?.['permission'] || (globalThis as any).app?.('permission');
        const commands = new PermissionCommands(registrar);
        await commands.cacheReset();
        this.info('Permission cache flushed.');
    }
}

export default CacheResetCommand;

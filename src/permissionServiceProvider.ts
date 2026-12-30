import path from 'node:path';
import ServiceProvider from '@ostro/support/serviceProvider';
import PermissionRegistrar, { InMemoryPermissionStore } from './permissionRegistrar';
import DatabasePermissionStore from './stores/databasePermissionStore';
import StartPermission from './middleware/startPermission';
import PermissionCommands from './commands/permissionCommands';
import CreateRoleCommand from './console/createRoleCommand';
import CreatePermissionCommand from './console/createPermissionCommand';
import CacheResetCommand from './console/cacheResetCommand';
import ShowCommand from './console/showCommand';
import Role from './models/role';
import Permission from './models/permission';
import Guard from './guard';
import { requirePermissionConfig } from './exceptions/permissionConfigNotFound';

/**
 * Class PermissionServiceProvider.
 */
class PermissionServiceProvider extends ServiceProvider {
    declare public $app: any;

    /**
     * Register PermissionRegistrar, StartPermission middleware, and PermissionCommands singletons.
     */
    public register(): void {
        this.$app.singleton('permission', ($app: any) => {
            const config = requirePermissionConfig($app['config']?.get?.('permission'));
            const defaultGuard = config.default_guard || Guard.getDefaultName($app);
            if (defaultGuard) {
                Guard.setDefaultName(defaultGuard);
            }
            const cache = $app['cache'] || null;
            const events = $app['events'] || null;
            const store =
                $app['permission.store'] ||
                ($app['db'] ? new DatabasePermissionStore($app['db'], config) : new InMemoryPermissionStore());
            const registrar = new PermissionRegistrar(store, cache, config, events);
            if (defaultGuard) {
                registrar.setDefaultGuardName(defaultGuard);
            }
            return registrar;
        });

        this.$app.singleton('permission.middleware', ($app: any) => {
            return new StartPermission($app);
        });

        this.$app.singleton('permission.commands', ($app: any) => {
            return new PermissionCommands($app['permission']);
        });

        this.$app.singleton('command.permission.create-role', ($app: any) => new CreateRoleCommand($app));
        this.$app.singleton('command.permission.create-permission', ($app: any) => new CreatePermissionCommand($app));
        this.$app.singleton('command.permission.cache-reset', ($app: any) => new CacheResetCommand($app));
        this.$app.singleton('command.permission.show', ($app: any) => new ShowCommand($app));

        if (typeof (this as any).commands === 'function') {
            this.commands([
                'command.permission.create-role',
                'command.permission.create-permission',
                'command.permission.cache-reset',
                'command.permission.show',
            ]);
        }
    }

    /**
     * Register publishable assets, bind default registrar on Role & Permission models,
     * and hook permission checks into @ostro/auth Gate when config/permission is published.
     */
    public boot(): void {
        if (typeof (this as any).publishes === 'function') {
            const isTs = this.$app?.config?.get?.('app.typescript') !== false;
            const ext = isTs ? 'ts' : 'js';
            const basePath =
                typeof this.$app?.basePath === 'function' ? this.$app.basePath() : process.cwd();
            const stubsDir = path.join(__dirname, 'stubs');

            (this as any).publishes(
                {
                    [path.join(stubsDir, `permission.config.${ext}.stub`)]: path.join(
                        basePath,
                        `config/permission.${ext}`
                    ),
                },
                'permission-config'
            );

            (this as any).publishes(
                {
                    [path.join(stubsDir, `create_permission_tables.${ext}.stub`)]: path.join(
                        basePath,
                        `database/migrations/create_permission_tables.${ext}`
                    ),
                },
                'permission-migrations'
            );
        }

        if (!this.$app['config']?.get?.('permission')) {
            return;
        }

        const registrar = this.$app['permission'];
        if (registrar) {
            Role.setRegistrar(registrar);
            Permission.setRegistrar(registrar);
        }
        const gate = this.$app['gate'];
        if (registrar && gate) {
            registrar.registerPermissions(gate);
        }
    }
}

export default PermissionServiceProvider;

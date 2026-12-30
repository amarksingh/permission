import { implement } from '@ostro/support/function';
import {
    Permission,
    Role,
    PermissionRegistrar,
    DatabasePermissionStore,
    PermissionServiceProvider,
    HasRoles,
    WildcardPermission,
    CreatePermissionTables,
    PermissionCommands,
    CreateRoleCommand,
    CreatePermissionCommand,
    CacheResetCommand,
    ShowCommand,
    RoleAlreadyExists,
    PermissionAlreadyExists,
    GuardDoesNotMatch,
    Guard,
    PermissionConfigNotFound,
    requirePermissionConfig,
    RoleMiddleware,
    PermissionMiddleware,
    RoleOrPermissionMiddleware,
    StartPermission,
    PermissionFacade,
    RoleAttachedEvent,
    RoleDetachedEvent,
    PermissionAttachedEvent,
    PermissionDetachedEvent,
} from '../src/index';

describe('@ostro/permission — Spatie v8 Features (Wildcards, Teams, DB Store, CLI, Strict Exceptions)', () => {
    const baseConfig = {
        table_names: {
            roles: 'roles',
            permissions: 'permissions',
            model_has_permissions: 'model_has_permissions',
            model_has_roles: 'model_has_roles',
            role_has_permissions: 'role_has_permissions',
        },
        column_names: {
            role_pivot_key: 'role_id',
            permission_pivot_key: 'permission_id',
            model_morph_key: 'model_id',
            team_foreign_key: 'team_id',
        },
        teams: false,
        enable_wildcard_permission: false,
        events_enabled: false,
        cache: {
            expiration_time: 60 * 24,
            key: 'ostro.permission.cache',
        },
    };

    beforeEach(() => {
        Guard.setDefaultName('web');
    });

    describe('requirePermissionConfig & PermissionConfigNotFound', () => {
        test('throws PermissionConfigNotFound when config is missing or incomplete, and accepts published config', () => {
            expect(() => requirePermissionConfig()).toThrow(PermissionConfigNotFound);
            expect(() => requirePermissionConfig(null)).toThrow(PermissionConfigNotFound);
            expect(() => requirePermissionConfig({})).toThrow(PermissionConfigNotFound);
            expect(() => requirePermissionConfig({ table_names: baseConfig.table_names })).toThrow(
                PermissionConfigNotFound
            );

            const err = PermissionConfigNotFound.make();
            expect(err.statusCode).toBe(500);
            expect(err.message).toContain('package:publish');
            expect(err).toBeInstanceOf(require('@ostro/contracts/permission/permissionConfigNotFound').default);
            expect(RoleAlreadyExists.create('admin')).toBeInstanceOf(
                require('@ostro/contracts/permission/roleAlreadyExists').default
            );
            expect(PermissionAlreadyExists.create('edit')).toBeInstanceOf(
                require('@ostro/contracts/permission/permissionAlreadyExists').default
            );
            expect(GuardDoesNotMatch.create('api', ['web'])).toBeInstanceOf(
                require('@ostro/contracts/permission/guardDoesNotMatch').default
            );

            const customErr = new PermissionConfigNotFound('Custom config error');
            expect(customErr.message).toBe('Custom config error');

            const valid = requirePermissionConfig({
                table_names: { ...baseConfig.table_names, roles: 'custom_roles' },
                column_names: { ...baseConfig.column_names, team_foreign_key: 'org_id' },
                teams: true,
                enable_wildcard_permission: true,
                events_enabled: true,
                default_guard: 'api',
            });
            expect(valid.teams).toBe(true);
            expect(valid.enable_wildcard_permission).toBe(true);
            expect(valid.events_enabled).toBe(true);
            expect(valid.default_guard).toBe('api');
            expect(valid.table_names.roles).toBe('custom_roles');
            expect(valid.column_names.team_foreign_key).toBe('org_id');
            expect(valid.cache.key).toBe('ostro.permission.cache');
            expect(valid.cache.expiration_time).toBe(60 * 24);
        });
    });

    describe('WildcardPermission', () => {
        test('matches exact, global wildcard, nested wildcard, subpart list, and mismatches', () => {
            expect(WildcardPermission.implies('*', 'anything.at.all')).toBe(true);
            expect(WildcardPermission.implies('posts.edit', 'posts.edit')).toBe(true);
            expect(WildcardPermission.implies('posts.*', 'posts.edit')).toBe(true);
            expect(WildcardPermission.implies('posts.*', 'posts.edit.42')).toBe(true);
            expect(WildcardPermission.implies('posts.create,edit.*', 'posts.edit.5')).toBe(true);
            expect(WildcardPermission.implies('posts.create,edit', 'posts.delete')).toBe(false);
            expect(WildcardPermission.implies('posts.edit', 'posts.edit.5')).toBe(false);
            expect(WildcardPermission.implies('posts.edit.*', 'posts.edit')).toBe(true);
            expect(WildcardPermission.implies('posts.edit.1', 'posts.edit')).toBe(false);
        });
    });

    describe('Strict Exceptions (AlreadyExists & GuardDoesNotMatch)', () => {
        test('RoleAlreadyExists, PermissionAlreadyExists, GuardDoesNotMatch', async () => {
            expect(RoleAlreadyExists.create('admin').message).toContain('admin');
            expect(PermissionAlreadyExists.create('edit').message).toContain('edit');
            expect(GuardDoesNotMatch.create('api', ['web']).message).toContain('api');

            const registrar = new PermissionRegistrar();
            await Permission.create(registrar, 'edit-posts');
            await expect(Permission.create(registrar, 'edit-posts')).rejects.toThrow(PermissionAlreadyExists);

            const role = await Role.create(registrar, 'editor');
            await expect(Role.create(registrar, 'editor')).rejects.toThrow(RoleAlreadyExists);

            const apiPerm = await Permission.create(registrar, 'api-read', 'api');
            const apiRole = await Role.create(registrar, 'api-admin', 'api');
            await expect(role.givePermissionTo(apiPerm)).rejects.toThrow(GuardDoesNotMatch);

            class BaseUser {
                constructor(public id: number) {}
            }
            class User extends implement(BaseUser, HasRoles) {
                static $permissionRegistrar = registrar;
            }
            const user: any = new User(1);
            await expect(user.assignRole(apiRole)).rejects.toThrow(GuardDoesNotMatch);
            await expect(user.givePermissionTo(apiPerm)).rejects.toThrow(GuardDoesNotMatch);
        });
    });

    describe('Teams (Multi-Tenancy), Wildcard Integration, hasExactRoles, checkPermissionTo', () => {
        test('isolates roles & permissions per teamId and supports wildcards', async () => {
            const cacheStore = new Map<string, any>();
            const cache = {
                remember: async (k: string, _ttl: number, cb: () => Promise<any>) => {
                    if (!cacheStore.has(k)) cacheStore.set(k, await cb());
                    return cacheStore.get(k);
                },
                forget: async (k: string) => cacheStore.delete(k),
            };
            const registrar = new PermissionRegistrar(undefined, cache, {
                teams: true,
                enable_wildcard_permission: true,
            });
            await Permission.create(registrar, 'posts.*');
            await Permission.create(registrar, 'billing.view');

            registrar.setPermissionsTeamId(100);
            expect(registrar.getPermissionsTeamId()).toBe(100);
            const team1Admin = await Role.create(registrar, 'admin');
            await team1Admin.givePermissionTo('posts.*');

            registrar.setPermissionsTeamId(200);
            const team2Viewer = await Role.create(registrar, 'viewer');
            await team2Viewer.givePermissionTo('billing.view');

            class BaseUser {
                constructor(public id: number) {}
            }
            class User extends implement(BaseUser, HasRoles) {
                static $permissionRegistrar = registrar;
            }
            const user: any = new User(1);

            // Team 100
            registrar.setPermissionsTeamId(100);
            await user.assignRole('admin');
            await user.givePermissionTo('posts.*');
            expect(await user.hasExactRoles(['admin'])).toBe(true);
            expect(await user.hasExactRoles('admin|viewer')).toBe(false);
            expect(await user.checkPermissionTo('posts.edit.99')).toBe(true);
            expect(await user.hasDirectPermission('posts.delete')).toBe(true);
            expect(await user.hasAnyPermission(['billing.view', 'posts.create'])).toBe(true);
            expect(await user.hasAllPermissions(['posts.create', 'posts.edit'])).toBe(true);
            expect(await team1Admin.hasPermissionTo('posts.edit.1')).toBe(true);

            // Team 200
            registrar.setPermissionsTeamId(200);
            await user.syncRoles(['viewer']);
            await user.syncPermissions('billing.view');
            expect(await user.hasExactRoles('viewer')).toBe(true);
            expect(await user.checkPermissionTo('posts.edit.99')).toBe(false);
            expect(await user.checkPermissionTo('billing.view')).toBe(true);
            await user.removeRole('viewer');
            await user.revokePermissionTo('billing.view');
            expect(await user.getRoleNames()).toEqual([]);
        });
    });

    describe('DatabasePermissionStore', () => {
        test('executes queries via db.table() and db() with teams enabled and disabled', async () => {
            const makeChain = (rows: any[] = [{ id: 1, name: 'edit', guard_name: 'web' }]) => {
                const chain: any = {
                    select: jest.fn(async () => rows),
                    insert: jest.fn(async () => [1]),
                    join: jest.fn(() => chain),
                    where: jest.fn(() => chain),
                    delete: jest.fn(async () => 1),
                };
                return chain;
            };

            const chain = makeChain();
            const dbWithTable = { table: jest.fn(() => chain) };
            const store = new DatabasePermissionStore(dbWithTable, { ...baseConfig, teams: true });

            expect(await store.allPermissions()).toHaveLength(1);
            expect((await store.createPermission('edit', 'web')).id).toBe(1);
            expect(await store.allRoles(10)).toHaveLength(1);
            expect((await store.createRole('admin', 'web', 10)).team_id).toBe(10);
            expect(await store.getRolePermissions(1)).toHaveLength(1);
            await store.attachPermissionToRole(1, 1);
            await store.detachPermissionFromRole(1, 1);
            expect(await store.getModelRoles('User', 1, 10)).toHaveLength(1);
            await store.attachRoleToModel('User', 1, 1, 10);
            await store.detachRoleFromModel('User', 1, 1, 10);
            expect(await store.getModelPermissions('User', 1, 10)).toHaveLength(1);
            await store.attachPermissionToModel('User', 1, 1, 10);
            await store.detachPermissionFromModel('User', 1, 1, 10);

            // Callable db(tableName) + non-array insert return + teams=false
            const scalarChain: any = {
                select: jest.fn(async () => []),
                insert: jest.fn(async () => 5),
                join: jest.fn(() => scalarChain),
                where: jest.fn(() => scalarChain),
                delete: jest.fn(async () => 1),
            };
            const callableDb = jest.fn(() => scalarChain);
            const storeNoTeams = new DatabasePermissionStore(callableDb, baseConfig);
            expect(() => new DatabasePermissionStore(callableDb)).toThrow(PermissionConfigNotFound);
            expect((await storeNoTeams.createPermission('p', 'web')).id).toBe(5);
            expect((await storeNoTeams.createRole('r', 'web')).id).toBe(5);
            expect(await storeNoTeams.allRoles()).toEqual([]);
            expect(await storeNoTeams.getModelRoles('User', 1)).toEqual([]);
            await storeNoTeams.attachRoleToModel('User', 1, 5);
            await storeNoTeams.detachRoleFromModel('User', 1, 5);
            expect(await storeNoTeams.getModelPermissions('User', 1)).toEqual([]);
            await storeNoTeams.attachPermissionToModel('User', 1, 5);
            await storeNoTeams.detachPermissionFromModel('User', 1, 5);
        });
    });

    describe('CreatePermissionTables (teams: true), PermissionCommands, PermissionServiceProvider ($app.db)', () => {
        test('migration up() with teams: true adds team_id columns', async () => {
            const col: any = { defaultTo: () => col, unsigned: () => col, nullable: () => col };
            const table: any = {
                increments: () => col,
                string: () => col,
                integer: () => col,
                bigInteger: () => col,
                timestamps: () => col,
                unique: () => col,
                primary: () => col,
            };
            const schema = {
                create: jest.fn(async (_n: string, cb: (t: any) => void) => cb(table)),
                dropIfExists: jest.fn(async () => undefined),
            };
            const mig = new CreatePermissionTables({ ...baseConfig, teams: true });
            expect(() => new CreatePermissionTables()).toThrow(PermissionConfigNotFound);
            await mig.up(schema);
            await mig.down(schema);
            expect(schema.create).toHaveBeenCalledTimes(5);
            expect(schema.dropIfExists).toHaveBeenCalledTimes(5);
        });

        test('PermissionCommands createRole, createPermission, cacheReset, show', async () => {
            const registrar = new PermissionRegistrar();
            const cmds = new PermissionCommands(registrar);

            await cmds.createPermission('publish-posts');
            await cmds.createRole('editor', 'web', ['edit-posts']);
            await cmds.createRole('viewer');
            expect(await cmds.cacheReset()).toBe(true);

            const tableOutput = await cmds.show();
            expect(tableOutput).toContain('Guard: web');
            expect(tableOutput).toContain('editor');
            expect(tableOutput).toContain('edit-posts');
            expect(tableOutput).toContain('✓');
            expect(tableOutput).toContain('·');

            // Assistant CLI Command wrappers
            const mockApp = { permission: registrar };
            const logs: string[] = [];

            const createPermCmd = new CreatePermissionCommand(mockApp);
            expect(createPermCmd.$signature).toContain('permission:create-permission');
            expect(createPermCmd.$description).toBeTruthy();
            createPermCmd.argument = (k: string) => (k === 'name' ? 'cli-perm' : undefined);
            createPermCmd.info = (msg: string) => logs.push(msg);
            await createPermCmd.handle();

            const createRoleCmd = new CreateRoleCommand(mockApp);
            expect(createRoleCmd.$signature).toContain('permission:create-role');
            expect(createRoleCmd.$description).toBeTruthy();
            createRoleCmd.argument = (k: string) =>
                k === 'name' ? 'cli-role' : k === 'permissions' ? 'cli-perm|edit-posts' : undefined;
            createRoleCmd.info = (msg: string) => logs.push(msg);
            await createRoleCmd.handle();

            const cacheResetCmd = new CacheResetCommand(mockApp);
            expect(cacheResetCmd.$signature).toBe('permission:cache-reset');
            expect(cacheResetCmd.$description).toBeTruthy();
            cacheResetCmd.info = (msg: string) => logs.push(msg);
            await cacheResetCmd.handle();

            const showCmd = new ShowCommand(mockApp);
            expect(showCmd.$signature).toContain('permission:show');
            expect(showCmd.$description).toBeTruthy();
            showCmd.argument = () => undefined;
            showCmd.line = (msg: string) => logs.push(msg);
            await showCmd.handle();

            expect(logs.some((l) => l.includes('cli-perm'))).toBe(true);
            expect(logs.some((l) => l.includes('cli-role'))).toBe(true);
            expect(logs.some((l) => l.includes('Permission cache flushed.'))).toBe(true);
        });

        test('PermissionServiceProvider wires DatabasePermissionStore and PermissionCommands when $app.db exists', () => {
            const bindings: Record<string, any> = {};
            const app: any = {
                singleton: (name: string, fn: any) => {
                    bindings[name] = fn;
                },
                config: { get: () => ({ ...baseConfig, teams: true }) },
                db: { table: () => ({}) },
            };
            const provider = new PermissionServiceProvider(app);
            provider.register();

            const registrar = bindings['permission'](app);
            expect(registrar.teams).toBe(true);
            expect(registrar.getStore()).toBeInstanceOf(DatabasePermissionStore);

            app['permission'] = registrar;
            expect(bindings['permission.commands'](app)).toBeInstanceOf(PermissionCommands);

            // Missing config rejects when resolving permission singleton, while boot still publishes stubs
            const published: any[] = [];
            const unconfiguredApp: any = {
                singleton: (name: string, fn: any) => {
                    bindings[name] = fn;
                },
                config: { get: (k: string) => (k === 'app.typescript' ? false : undefined) },
                basePath: () => '/tmp/demo',
            };
            const unconfiguredProvider: any = new PermissionServiceProvider(unconfiguredApp);
            unconfiguredProvider.publishes = (paths: any, group: string) => published.push({ paths, group });
            unconfiguredProvider.register();
            expect(() => bindings['permission'](unconfiguredApp)).toThrow(PermissionConfigNotFound);
            expect(() => unconfiguredProvider.boot()).not.toThrow();
            expect(published).toHaveLength(2);
        });
    });

    describe('Zero-Boilerplate Static API, Multi-Guards, Events, Middleware.using(), and PermissionFacade', () => {
        test('Role & Permission static object/string API with default registrar', async () => {
            const registrar = new PermissionRegistrar();
            Role.setRegistrar(registrar);
            Permission.setRegistrar(registrar);
            expect(Role.getRegistrar()).toBe(registrar);
            expect(Permission.getRegistrar()).toBe(registrar);

            const p1 = await Permission.create({ name: 'write-docs' });
            const p2 = await Permission.findOrCreate({ name: 'read-docs', guard_name: 'api' });
            expect((await Permission.findByName('write-docs')).id).toBe(p1.id);
            expect((await Permission.findByName('read-docs', 'api')).id).toBe(p2.id);
            expect((await Permission.findById(p1.id)).name).toBe('write-docs');
            expect((await Permission.findById(p2.id, 'api')).name).toBe('read-docs');

            const r1 = await Role.create({ name: 'writer' });
            const r2 = await Role.findOrCreate({ name: 'api-writer', guard_name: 'api' });
            expect((await Role.findByName('writer')).id).toBe(r1.id);
            expect((await Role.findByName('api-writer', 'api')).id).toBe(r2.id);
            expect((await Role.findById(r1.id)).name).toBe('writer');
            expect((await Role.findById(r2.id, 'api')).name).toBe('api-writer');
        });

        test('Multi-guard model ($guardName array), hasPermissionViaRole, getPermissionNames, and opt-in events', async () => {
            const emitted: string[] = [];
            const emitter = { emit: (name: string) => emitted.push(name) };
            const registrar = new PermissionRegistrar(undefined, null, { events_enabled: true }, emitter);
            const dispatched: string[] = [];
            const dispatcher = { dispatch: (name: string) => dispatched.push(name) };

            const pWeb = await Permission.create(registrar, 'web-edit', 'web');
            const pApi = await Permission.create(registrar, 'api-edit', 'api');
            const rWeb = await Role.create(registrar, 'web-editor', 'web');
            const rApi = await Role.create(registrar, 'api-editor', 'api');
            await rWeb.givePermissionTo(pWeb);
            await rApi.givePermissionTo(pApi);

            class BaseUser {
                constructor(public id: number) {}
            }
            class MultiGuardUser extends implement(BaseUser, HasRoles) {
                static $permissionRegistrar = registrar;
                public $guardName = ['web', 'api'];
            }

            const u: any = new MultiGuardUser(1);
            await u.assignRole(rWeb, rApi);
            await u.givePermissionTo(pWeb, pApi);
            expect(await u.hasPermissionViaRole('web-edit', 'web')).toBe(true);
            expect(await u.hasPermissionViaRole('api-edit', 'api')).toBe(true);
            expect(await u.getPermissionNames('web')).toEqual(['web-edit']);
            expect(await u.getPermissionNames('api')).toEqual(['api-edit']);

            await u.removeRole(rWeb);
            await u.revokePermissionTo(pWeb);
            expect(emitted).toEqual([
                RoleAttachedEvent.eventName,
                PermissionAttachedEvent.eventName,
                RoleDetachedEvent.eventName,
                PermissionDetachedEvent.eventName,
            ]);

            // dispatch() fallback + empty $guardName array fallback
            registrar.setEvents(dispatcher);
            registrar.dispatchEvent('test.event', {});
            expect(dispatched).toEqual(['test.event']);
            registrar.setEvents({});
            registrar.dispatchEvent('noop', {});

            u.$guardName = [];
            expect(u.getGuardNames()).toEqual(['web']);
        });

        test('Middleware.using(), StartPermission.unlessRole(), and PermissionFacade', async () => {
            expect(RoleMiddleware.using('admin|editor')).toBe('role:admin|editor');
            expect(RoleMiddleware.using(['admin', 'editor'], 'api')).toBe('role:admin|editor,api');
            expect(PermissionMiddleware.using('edit-posts')).toBe('permission:edit-posts');
            expect(PermissionMiddleware.using(['edit-posts', 'delete-posts'], 'api')).toBe(
                'permission:edit-posts|delete-posts,api'
            );
            expect(RoleOrPermissionMiddleware.using('admin|edit-posts')).toBe('role_or_permission:admin|edit-posts');
            expect(RoleOrPermissionMiddleware.using(['admin', 'edit-posts'], 'api')).toBe(
                'role_or_permission:admin|edit-posts,api'
            );

            const auth: any = {
                guard: () => ({ user: async () => ({ hasRole: async (r: any) => r === 'admin' }) }),
            };
            StartPermission.attachToAuth(auth);
            expect(await auth.unlessRole('admin')).toBe(false);
            expect(await auth.unlessRole('editor')).toBe(true);

            expect(PermissionFacade.getFacadeAccessor()).toBe('permission');

            // Dynamic Guard resolution without hardcoded 'web'
            expect(Guard.getDefaultName({ config: { get: () => 'jwt' } })).toBe('jwt');
            expect(Guard.getDefaultName({ auth: { getDefaultDriver: () => 'passport' } })).toBe('passport');
            (globalThis as any).app = { config: { get: () => 'admin' } };
            try {
                expect(Guard.getDefaultName()).toBe('admin');
            } finally {
                delete (globalThis as any).app;
            }
            (globalThis as any).app = { auth: { getDefaultDriver: () => 'api' } };
            try {
                expect(Guard.getDefaultName()).toBe('api');
            } finally {
                delete (globalThis as any).app;
            }
        });
    });
});

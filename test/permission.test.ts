import { implement } from '@ostro/support/function';
import {
    Permission,
    Role,
    PermissionRegistrar,
    InMemoryPermissionStore,
    PermissionServiceProvider,
    HasRoles,
    RoleMiddleware,
    PermissionMiddleware,
    RoleOrPermissionMiddleware,
    StartPermission,
    CreatePermissionTables,
    UnauthorizedException,
    RoleDoesNotExist,
    PermissionDoesNotExist,
    Guard,
    createViewHelpers,
} from '../src/index';

describe('@ostro/permission — Roles, Permissions, Registrar, Middleware, Migration, ServiceProvider', () => {
    beforeEach(() => {
        Guard.setDefaultName('web');
    });
    describe('Exceptions', () => {
        test('UnauthorizedException static factories', () => {
            const r = UnauthorizedException.forRoles(['admin']);
            expect(r.statusCode).toBe(403);
            expect(r.requiredRoles).toEqual(['admin']);
            expect(r.message).toContain('admin');

            const p = UnauthorizedException.forPermissions(['edit']);
            expect(p.requiredPermissions).toEqual(['edit']);
            expect(p.message).toContain('edit');

            const rp = UnauthorizedException.forRolesOrPermissions(['admin', 'edit']);
            expect(rp.requiredRoles).toEqual(['admin', 'edit']);
            expect(rp.requiredPermissions).toEqual(['admin', 'edit']);

            const nl = UnauthorizedException.notLoggedIn();
            expect(nl.message).toBe('User is not logged in.');
            expect(new UnauthorizedException('custom').requiredRoles).toEqual([]);
        });

        test('RoleDoesNotExist and PermissionDoesNotExist', () => {
            expect(RoleDoesNotExist.named('ghost').message).toContain('ghost');
            expect(RoleDoesNotExist.named('ghost', 'api').message).toContain('api');
            expect(RoleDoesNotExist.withId(99).message).toContain('99');
            expect(RoleDoesNotExist.withId(99, 'api').message).toContain('api');

            expect(PermissionDoesNotExist.create('fly').message).toContain('fly');
            expect(PermissionDoesNotExist.create('fly', 'api').message).toContain('api');
            expect(PermissionDoesNotExist.withId(77).message).toContain('77');
            expect(PermissionDoesNotExist.withId(77, 'api').message).toContain('api');
        });
    });

    describe('Permission, Role, and PermissionRegistrar', () => {
        test('create, findByName, findById, findOrCreate, attach/detach/sync, and caching', async () => {
            const cacheStore = new Map<string, any>();
            const cache = {
                remember: jest.fn(async (key: string, _ttl: number, cb: () => Promise<any>) => {
                    if (!cacheStore.has(key)) cacheStore.set(key, await cb());
                    return cacheStore.get(key);
                }),
                forget: jest.fn(async (key: string) => {
                    cacheStore.delete(key);
                }),
            };

            const store = new InMemoryPermissionStore();
            const registrar = new PermissionRegistrar(store, cache);
            expect(registrar.getStore()).toBe(store);
            registrar.setStore(store);

            const p1 = await Permission.create(registrar, 'edit-posts');
            const p2 = await Permission.findOrCreate(registrar, 'publish-posts');
            const p1Again = await Permission.findOrCreate(registrar, 'edit-posts');
            expect(p1Again.id).toBe(p1.id);

            expect((await Permission.findByName(registrar, 'edit-posts')).id).toBe(p1.id);
            expect((await Permission.findById(registrar, p2.id)).name).toBe('publish-posts');
            await expect(Permission.findByName(registrar, 'missing')).rejects.toThrow(PermissionDoesNotExist);
            await expect(Permission.findById(registrar, 999)).rejects.toThrow(PermissionDoesNotExist);

            const role = await Role.create(registrar, 'editor');
            const roleAgain = await Role.findOrCreate(registrar, 'editor');
            expect(roleAgain.id).toBe(role.id);
            const role2 = await Role.findOrCreate(registrar, 'admin');

            expect((await Role.findByName(registrar, 'editor')).id).toBe(role.id);
            expect((await Role.findById(registrar, role2.id)).name).toBe('admin');
            await expect(Role.findByName(registrar, 'ghost')).rejects.toThrow(RoleDoesNotExist);
            await expect(Role.findById(registrar, 999)).rejects.toThrow(RoleDoesNotExist);

            // Role permissions
            await role.givePermissionTo('edit-posts', p2);
            expect(await role.hasPermissionTo('edit-posts')).toBe(true);
            expect(await role.hasPermissionTo(p2)).toBe(true);

            await role.revokePermissionTo('publish-posts');
            expect(await role.hasPermissionTo('publish-posts')).toBe(false);
            await role.revokePermissionTo(p1);
            expect(await role.hasPermissionTo('edit-posts')).toBe(false);

            await role.syncPermissions('edit-posts', 'publish-posts');
            await role.syncPermissions('edit-posts');
            expect((await role.permissions()).map((p) => p.name)).toEqual(['edit-posts']);
            await role.syncPermissions('edit-posts', 'publish-posts');
            expect((await role.permissions()).map((p) => p.name)).toEqual(['edit-posts', 'publish-posts']);

            // Detaching and reading from non-existent keys covers fallback branches
            expect(await store.getRolePermissions('nonexistent')).toEqual([]);
            expect(await store.getModelRoles('Ghost', '99')).toEqual([]);
            expect(await store.getModelPermissions('Ghost', '99')).toEqual([]);
            await store.detachPermissionFromRole('nonexistent', '1');
            await store.detachRoleFromModel('Ghost', '99', '1');
            await store.detachPermissionFromModel('Ghost', '99', '1');

            // Cached reads hit memory cache on second call
            expect((await registrar.getPermissions()).length).toBe(2);
            expect((await registrar.getRoles()).length).toBe(2);
            expect(cache.remember).toHaveBeenCalled();

            // Non-cached registrar
            const bareRegistrar = new PermissionRegistrar();
            expect(await bareRegistrar.getPermissions()).toEqual([]);
            expect(await bareRegistrar.getRoles()).toEqual([]);
            await bareRegistrar.forgetCachedPermissions();
        });

        test('registerPermissions hooks into Gate.before()', async () => {
            const registrar = new PermissionRegistrar();
            expect(registrar.registerPermissions(null)).toBe(false);

            let beforeHook: any = null;
            const gate = {
                before: (fn: any) => {
                    beforeHook = fn;
                },
            };
            expect(registrar.registerPermissions(gate)).toBe(true);
            expect(await beforeHook(null, 'edit')).toBeNull();
            expect(await beforeHook({ hasPermissionTo: async () => true }, 'edit')).toBe(true);
            expect(await beforeHook({ hasPermissionTo: async () => false }, 'edit')).toBeNull();
        });
    });

    describe('HasRoles trait (with implement)', () => {
        class BaseUser {
            constructor(public id: number) {}
        }

        test('assignRole, removeRole, syncRoles, direct & role permissions, can/cannot/canAny, and checks', async () => {
            const registrar = new PermissionRegistrar();
            const pEdit = await Permission.create(registrar, 'edit-posts');
            await Permission.create(registrar, 'delete-posts');
            await Permission.create(registrar, 'api-only', 'api');
            const rEditor = await Role.create(registrar, 'editor');
            const rAdmin = await Role.create(registrar, 'admin');
            await Role.create(registrar, 'api-role', 'api');
            await rEditor.givePermissionTo('edit-posts');
            await rAdmin.givePermissionTo('edit-posts', 'delete-posts');

            class User extends implement(BaseUser, HasRoles) {
                static $permissionRegistrar = registrar;
            }
            const user: any = new User(10);

            await user.assignRole('editor', rAdmin);
            expect(await user.getRoleNames()).toEqual(['editor', 'admin']);
            expect(await user.hasRole('editor')).toBe(true);
            expect(await user.hasRole('editor|ghost')).toBe(true);
            expect(await user.hasAnyRole(['admin'])).toBe(true);
            expect(await user.hasAllRoles('editor|admin')).toBe(true);
            expect(await user.hasAllRoles(['editor', 'ghost'])).toBe(false);

            await user.removeRole('admin');
            expect(await user.hasRole('admin')).toBe(false);
            await user.removeRole(rEditor);
            expect(await user.getRoleNames()).toEqual([]);

            await user.syncRoles(['editor']);
            await user.syncRoles(['editor']);
            expect(await user.getRoleNames()).toEqual(['editor']);

            // Direct & role permissions
            await user.givePermissionTo('delete-posts', pEdit);
            expect(await user.hasDirectPermission('delete-posts')).toBe(true);
            expect(await user.hasPermissionTo('edit-posts')).toBe(true);
            expect(await user.hasAnyPermission('delete-posts|missing')).toBe(true);
            expect(await user.hasAnyPermission(['missing'])).toBe(false);
            expect(await user.hasAllPermissions('edit-posts|delete-posts')).toBe(true);
            expect(await user.hasAllPermissions(['edit-posts', 'missing'])).toBe(false);
            expect((await user.getAllPermissions()).length).toBe(2);

            // can / cannot / canAny without gate (falls back to hasPermissionTo / hasAnyPermission)
            expect(await user.can('edit-posts')).toBe(true);
            expect(await user.cannot('missing')).toBe(true);
            expect(await user.canAny(['missing', 'edit-posts'])).toBe(true);

            // can / canAny with gate (instance setGate & static $gate)
            const mockGate = {
                forUser: () => ({
                    allows: async (a: string) => a === 'gate-only',
                    any: async (arr: string[]) => arr.includes('gate-only'),
                }),
            };
            user.setGate(mockGate);
            expect(await user.can('gate-only')).toBe(true);
            expect(await user.canAny(['gate-only'])).toBe(true);

            class StaticGateUser extends implement(BaseUser, HasRoles) {
                static $gate = mockGate;
            }
            expect((new StaticGateUser(1) as any).resolveGate()).toBe(mockGate);

            await user.revokePermissionTo('delete-posts');
            expect(await user.hasDirectPermission('delete-posts')).toBe(false);
            await user.revokePermissionTo(pEdit);
            await user.syncPermissions('delete-posts');
            await user.syncPermissions('delete-posts');
            expect((await user.getDirectPermissions()).map((p: any) => p.name)).toEqual(['delete-posts']);

            // Role with non-matching guard permission is filtered out
            await registrar.getStore().attachPermissionToRole(rEditor.id, (await Permission.findByName(registrar, 'api-only', 'api')).id);
            expect((await user.getPermissionsViaRoles('web')).map((p: any) => p.name)).toEqual(['edit-posts']);

            // setPermissionRegistrar & global app fallback & null fallback
            class BareUser extends implement(BaseUser, HasRoles) {}
            const u2: any = new BareUser(20);
            u2.$guardName = '';
            expect(u2.getGuardName()).toBe('web');
            u2.$guardName = 'api';
            expect(u2.getGuardName()).toBe('api');
            expect(HasRoles.prototype.getModelType.call(Object.create(null))).toBe('User');
            expect(u2.resolvePermissionRegistrar()).toBeNull();
            expect(u2.resolveGate()).toBeNull();
            u2.setPermissionRegistrar(registrar);
            expect(u2.resolvePermissionRegistrar()).toBe(registrar);

            (globalThis as any).app = {
                make: (k: string) => (k === 'permission' ? registrar : k === 'gate' ? mockGate : null),
            };
            try {
                const u3: any = new BareUser(30);
                expect(u3.resolvePermissionRegistrar()).toBe(registrar);
                expect(u3.resolveGate()).toBe(mockGate);
            } finally {
                delete (globalThis as any).app;
            }
        });
    });

    describe('Route Middleware (Role, Permission, RoleOrPermission)', () => {
        test('RoleMiddleware allows matching role and throws otherwise', async () => {
            const next = jest.fn(() => 'ok');
            const mw = new RoleMiddleware('admin|editor');
            const mwArr = new RoleMiddleware(['admin']);

            await expect(mw.handle({ request: {}, next })).rejects.toThrow('User is not logged in.');
            await expect(
                mw.handle({ request: { auth: { guard: () => ({ user: async () => ({}) }) } }, next })
            ).rejects.toThrow(UnauthorizedException);

            const user = { hasAnyRole: async (r: string[]) => r.includes('editor') };
            expect(await mw.handle({ request: { auth: { guard: () => ({ user: async () => user }) } }, next })).toBe('ok');
            await expect(
                mwArr.handle({ request: { auth: { guard: () => ({ user: async () => user }) } }, next })
            ).rejects.toThrow(UnauthorizedException);
        });

        test('PermissionMiddleware allows matching permission and throws otherwise', async () => {
            const next = jest.fn(() => 'ok');
            const mw = new PermissionMiddleware('edit-posts|publish-posts');
            const mwArr = new PermissionMiddleware(['delete-posts']);

            await expect(mw.handle({ request: {}, next })).rejects.toThrow('User is not logged in.');
            await expect(
                mw.handle({ request: { auth: { guard: () => ({ user: async () => ({}) }) } }, next })
            ).rejects.toThrow(UnauthorizedException);

            const user = { hasAnyPermission: async (p: string[]) => p.includes('edit-posts') };
            expect(await mw.handle({ request: { auth: { guard: () => ({ user: async () => user }) } }, next })).toBe('ok');
            await expect(
                mwArr.handle({ request: { auth: { guard: () => ({ user: async () => user }) } }, next })
            ).rejects.toThrow(UnauthorizedException);
        });

        test('RoleOrPermissionMiddleware allows matching role OR permission and throws otherwise', async () => {
            const next = jest.fn(() => 'ok');
            const mw = new RoleOrPermissionMiddleware('admin|edit-posts');
            const mwArr = new RoleOrPermissionMiddleware(['super']);

            await expect(mw.handle({ request: {}, next })).rejects.toThrow('User is not logged in.');
            await expect(
                mw.handle({ request: { auth: { guard: () => ({ user: async () => ({}) }) } }, next })
            ).rejects.toThrow(UnauthorizedException);

            const userByRole = { hasAnyRole: async () => true, hasAnyPermission: async () => false };
            expect(
                await mw.handle({ request: { auth: { guard: () => ({ user: async () => userByRole }) } }, next })
            ).toBe('ok');

            const userByPerm = { hasAnyRole: async () => false, hasAnyPermission: async () => true };
            expect(
                await mw.handle({ request: { auth: { guard: () => ({ user: async () => userByPerm }) } }, next })
            ).toBe('ok');

            const userNone = { hasAnyRole: async () => false, hasAnyPermission: async () => false };
            await expect(
                mwArr.handle({ request: { auth: { guard: () => ({ user: async () => userNone }) } }, next })
            ).rejects.toThrow(UnauthorizedException);
        });
    });

    describe('CreatePermissionTables Migration & PermissionServiceProvider', () => {
        test('migration up() creates 5 tables and down() drops 5 tables', async () => {
            const created: string[] = [];
            const dropped: string[] = [];
            const col: any = { defaultTo: () => col, unsigned: () => col };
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
                create: async (name: string, cb: (t: any) => void) => {
                    created.push(name);
                    cb(table);
                },
                dropIfExists: async (name: string) => {
                    dropped.push(name);
                },
            };

            const sampleConfig = {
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
                cache: { expiration_time: 1440, key: 'ostro.permission.cache' },
            };

            const mig = new CreatePermissionTables(sampleConfig);
            await mig.up(schema);
            expect(created).toEqual([
                'permissions',
                'roles',
                'role_has_permissions',
                'model_has_roles',
                'model_has_permissions',
            ]);
            await mig.down(schema);
            expect(dropped).toEqual([
                'model_has_permissions',
                'model_has_roles',
                'role_has_permissions',
                'roles',
                'permissions',
            ]);
        });

        test('PermissionServiceProvider registers singleton and boots Gate integration', () => {
            const bindings: Record<string, any> = {};
            const gate = { before: jest.fn() };
            const sampleConfig = {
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
                cache: { expiration_time: 1440, key: 'ostro.permission.cache' },
            };
            const app: any = {
                singleton: (name: string, fn: any) => {
                    bindings[name] = fn;
                },
                config: { get: (k: string) => (k === 'permission' ? sampleConfig : undefined) },
                gate,
            };

            const provider = new PermissionServiceProvider(app);
            provider.register();
            const registrar = bindings['permission'](app);
            expect(registrar).toBeInstanceOf(PermissionRegistrar);
            const mw = bindings['permission.middleware'](app);
            expect(mw).toBeInstanceOf(StartPermission);
            expect(bindings['permission.middleware']({})).toBeInstanceOf(StartPermission);

            app['permission'] = registrar;
            provider.boot();
            expect(gate.before).toHaveBeenCalledTimes(1);

            // boot when gate/config missing does not throw
            const providerNoGate = new PermissionServiceProvider({});
            expect(() => providerNoGate.boot()).not.toThrow();
        });
    });

    describe('StartPermission middleware (dynamic helpers.auth.can / hasRole / hasPermission)', () => {
        test('dynamically attaches gate and RBAC helpers onto request.auth', async () => {
            const gate = {
                forUser: (u: any) => ({
                    allows: async (ability: string) => u?.id === 1 && ability === 'edit-posts',
                    any: async (abilities: string[]) => u?.id === 1 && abilities.includes('edit-posts'),
                }),
            };
            const user = {
                id: 1,
                can: async (a: string) => a === 'direct-can',
                canAny: async (arr: string[]) => arr.includes('direct-can'),
                hasRole: async (r: any) => r === 'admin',
                hasAnyRole: async () => true,
                hasAllRoles: async () => false,
                hasPermissionTo: async (p: string) => p === 'edit-posts',
                hasAnyPermission: async () => true,
                hasAllPermissions: async () => false,
            };

            const next = jest.fn(() => 'ok');
            const auth: any = { guard: () => ({ user: async () => user }) };
            const mw = new StartPermission(gate);
            expect(await mw.handle({ request: { auth }, next })).toBe('ok');

            expect(await auth.can('edit-posts')).toBe(true);
            expect(await auth.cannot('edit-posts')).toBe(false);
            expect(await auth.canAny(['delete-posts', 'edit-posts'])).toBe(true);
            expect(await auth.hasRole('admin')).toBe(true);
            expect(await auth.hasAnyRole(['admin'])).toBe(true);
            expect(await auth.hasAllRoles(['admin', 'editor'])).toBe(false);
            expect(await auth.hasPermission('edit-posts')).toBe(true);
            expect(await auth.hasAnyPermission(['edit-posts'])).toBe(true);
            expect(await auth.hasAllPermissions(['edit-posts', 'delete'])).toBe(false);

            // Without gate: falls back to user.can / user.canAny or false when null/no guard
            const authNoGate: any = { guard: () => ({ user: async () => user }) };
            await new StartPermission().handle({ request: { auth: authNoGate }, next });
            expect(await authNoGate.can('direct-can')).toBe(true);
            expect(await authNoGate.canAny(['direct-can'])).toBe(true);

            const authNoGuard: any = {};
            StartPermission.attachToAuth(authNoGuard);
            expect(await authNoGuard.can('x')).toBe(false);
            expect(await authNoGuard.canAny(['x'])).toBe(false);
            expect(await authNoGuard.hasRole('x')).toBe(false);

            // Request without auth passes through cleanly, and container app injection resolves gate
            expect(await new StartPermission().handle({ request: {}, next })).toBe('ok');
            const authFromApp: any = { guard: () => ({ user: async () => user }) };
            await new StartPermission({ make: () => gate }).handle({ request: { auth: authFromApp }, next });
            expect(await authFromApp.can('edit-posts')).toBe(true);

            // Rejects request if container has config without published config/permission
            const unconfiguredApp: any = {
                make: () => gate,
                config: { get: () => undefined },
            };
            await expect(
                new StartPermission(unconfiguredApp).handle({ request: { auth: authFromApp }, next })
            ).rejects.toThrow('package:publish');
            await expect(
                new StartPermission().handle({ request: { app: unconfiguredApp, auth: authFromApp }, next })
            ).rejects.toThrow('package:publish');
        });
    });

    describe('createViewHelpers', () => {
        test('preloads roles and permissions for synchronous view checks and handles null user', async () => {
            const guest = await createViewHelpers(null);
            expect(guest.roles).toEqual([]);
            expect(guest.permissions).toEqual([]);
            expect(guest.hasRole('admin')).toBe(false);
            expect(guest.can('edit-posts')).toBe(false);
            expect(guest.cannot('edit-posts')).toBe(true);

            const mockUser = {
                getRoleNames: async () => ['editor'],
                getAllPermissions: async () => [{ name: 'edit-posts' }, { name: 'view-posts' }],
            };
            const authz = await createViewHelpers(mockUser);
            expect(authz.roles).toEqual(['editor']);
            expect(authz.permissions).toEqual(['edit-posts', 'view-posts']);
            expect(authz.hasRole('admin|editor')).toBe(true);
            expect(authz.hasAnyRole(['admin', 'editor'])).toBe(true);
            expect(authz.hasAllRoles('editor')).toBe(true);
            expect(authz.hasAllRoles(['editor', 'admin'])).toBe(false);
            expect(authz.hasPermission('edit-posts|delete-posts')).toBe(true);
            expect(authz.hasAnyPermission(['view-posts'])).toBe(true);
            expect(authz.hasAllPermissions('edit-posts|view-posts')).toBe(true);
            expect(authz.hasAllPermissions(['edit-posts', 'delete-posts'])).toBe(false);
            expect(authz.can('edit-posts')).toBe(true);
            expect(authz.cannot('delete-posts')).toBe(true);
        });
    });
});

import Permission from './models/permission';
import Role from './models/role';
import PermissionRegistrar, { InMemoryPermissionStore } from './permissionRegistrar';
import DatabasePermissionStore from './stores/databasePermissionStore';
import PermissionServiceProvider from './permissionServiceProvider';
import HasRoles from './traits/hasRoles';
import WildcardPermission from './wildcardPermission';
import Guard from './guard';
import RoleMiddleware from './middleware/roleMiddleware';
import PermissionMiddleware from './middleware/permissionMiddleware';
import RoleOrPermissionMiddleware from './middleware/roleOrPermissionMiddleware';
import StartPermission from './middleware/startPermission';
import CreatePermissionTables from './migrations/createPermissionTables';
import PermissionCommands from './commands/permissionCommands';
import CreateRoleCommand from './console/createRoleCommand';
import CreatePermissionCommand from './console/createPermissionCommand';
import CacheResetCommand from './console/cacheResetCommand';
import ShowCommand from './console/showCommand';
import UnauthorizedException from './exceptions/unauthorizedException';
import RoleDoesNotExist from './exceptions/roleDoesNotExist';
import PermissionDoesNotExist from './exceptions/permissionDoesNotExist';
import RoleAlreadyExists from './exceptions/roleAlreadyExists';
import PermissionAlreadyExists from './exceptions/permissionAlreadyExists';
import GuardDoesNotMatch from './exceptions/guardDoesNotMatch';
import PermissionConfigNotFound, {
    requirePermissionConfig,
    type PermissionConfig,
    type PermissionTableNames,
    type PermissionColumnNames,
} from './exceptions/permissionConfigNotFound';
import createViewHelpers, { type PermissionViewHelpers } from './viewHelpers';
import PermissionFacade from './facades/permission';
import {
    RoleAttachedEvent,
    RoleDetachedEvent,
    PermissionAttachedEvent,
    PermissionDetachedEvent,
} from './events/index';

export {
    Permission,
    Role,
    PermissionRegistrar,
    InMemoryPermissionStore,
    DatabasePermissionStore,
    PermissionServiceProvider,
    HasRoles,
    WildcardPermission,
    Guard,
    RoleMiddleware,
    PermissionMiddleware,
    RoleOrPermissionMiddleware,
    StartPermission,
    CreatePermissionTables,
    PermissionCommands,
    CreateRoleCommand,
    CreatePermissionCommand,
    CacheResetCommand,
    ShowCommand,
    UnauthorizedException,
    RoleDoesNotExist,
    PermissionDoesNotExist,
    RoleAlreadyExists,
    PermissionAlreadyExists,
    GuardDoesNotMatch,
    PermissionConfigNotFound,
    requirePermissionConfig,
    createViewHelpers,
    PermissionFacade,
    RoleAttachedEvent,
    RoleDetachedEvent,
    PermissionAttachedEvent,
    PermissionDetachedEvent,
};
export type { PermissionViewHelpers, PermissionConfig, PermissionTableNames, PermissionColumnNames };

export default PermissionRegistrar;

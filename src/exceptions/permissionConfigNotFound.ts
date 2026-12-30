import BasePermissionConfigNotFound from '@ostro/contracts/permission/permissionConfigNotFound';

export interface PermissionTableNames {
    roles: string;
    permissions: string;
    model_has_permissions: string;
    model_has_roles: string;
    role_has_permissions: string;
}

export interface PermissionColumnNames {
    role_pivot_key: string;
    permission_pivot_key: string;
    model_morph_key: string;
    team_foreign_key: string;
}

export interface PermissionConfig {
    table_names: PermissionTableNames;
    column_names: PermissionColumnNames;
    teams: boolean;
    enable_wildcard_permission: boolean;
    events_enabled: boolean;
    default_guard?: string;
    cache: {
        expiration_time: number;
        key: string;
    };
}

class PermissionConfigNotFound extends BasePermissionConfigNotFound {
    public override statusCode: number = 500;

    constructor(message?: string) {
        super(
            message ||
                'Permission configuration [config/permission] not found. ' +
                    'Please publish the package configuration before proceeding: ' +
                    'npx ts-node assistant package:publish --provider="PermissionServiceProvider"'
        );
        this.name = 'PermissionConfigNotFound';
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static make(): PermissionConfigNotFound {
        return new PermissionConfigNotFound();
    }
}

export function requirePermissionConfig(config?: Partial<PermissionConfig> | null): PermissionConfig {
    if (!config || !config.table_names || !config.column_names) {
        throw PermissionConfigNotFound.make();
    }
    return {
        table_names: config.table_names,
        column_names: config.column_names,
        teams: Boolean(config.teams),
        enable_wildcard_permission: Boolean(config.enable_wildcard_permission),
        events_enabled: Boolean(config.events_enabled),
        default_guard: config.default_guard,
        cache: {
            expiration_time: config.cache?.expiration_time ?? 60 * 24,
            key: config.cache?.key ?? 'ostro.permission.cache',
        },
    };
}

export default PermissionConfigNotFound;

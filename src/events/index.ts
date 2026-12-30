export class RoleAttachedEvent {
    public static readonly eventName = 'permission.role.attached';
    constructor(
        public readonly model: any,
        public readonly rolesOrIds: any
    ) {}
}

export class RoleDetachedEvent {
    public static readonly eventName = 'permission.role.detached';
    constructor(
        public readonly model: any,
        public readonly rolesOrIds: any
    ) {}
}

export class PermissionAttachedEvent {
    public static readonly eventName = 'permission.permission.attached';
    constructor(
        public readonly model: any,
        public readonly permissionsOrIds: any
    ) {}
}

export class PermissionDetachedEvent {
    public static readonly eventName = 'permission.permission.detached';
    constructor(
        public readonly model: any,
        public readonly permissionsOrIds: any
    ) {}
}

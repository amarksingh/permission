import BaseUnauthorizedException from '@ostro/contracts/permission/unauthorizedException';

/**
 * Exception thrown when a user lacks required roles or permissions.
 */
class UnauthorizedException extends BaseUnauthorizedException {
    public override statusCode: number = 403;
    public requiredRoles: string[];
    public requiredPermissions: string[];

    constructor(
        message: string,
        requiredRoles: string[] = [],
        requiredPermissions: string[] = []
    ) {
        super(message);
        this.name = 'UnauthorizedException';
        this.requiredRoles = requiredRoles;
        this.requiredPermissions = requiredPermissions;
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static forRoles(roles: string[]): UnauthorizedException {
        return new UnauthorizedException(
            `User does not have the right roles. Necessary roles are ${roles.join(', ')}`,
            roles,
            []
        );
    }

    public static forPermissions(permissions: string[]): UnauthorizedException {
        return new UnauthorizedException(
            `User does not have the right permissions. Necessary permissions are ${permissions.join(', ')}`,
            [],
            permissions
        );
    }

    public static forRolesOrPermissions(rolesOrPermissions: string[]): UnauthorizedException {
        return new UnauthorizedException(
            `User does not have any of the necessary access rights: ${rolesOrPermissions.join(', ')}`,
            rolesOrPermissions,
            rolesOrPermissions
        );
    }

    public static notLoggedIn(): UnauthorizedException {
        return new UnauthorizedException('User is not logged in.');
    }
}

export default UnauthorizedException;

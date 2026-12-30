import BasePermissionAlreadyExists from '@ostro/contracts/permission/permissionAlreadyExists';
import Guard from '../guard';

/**
 * Exception thrown when attempting to create a duplicate permission for the same guard.
 */
class PermissionAlreadyExists extends BasePermissionAlreadyExists {
    constructor(message: string) {
        super(message);
        this.name = 'PermissionAlreadyExists';
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static create(
        permissionName: string,
        guardName: string = Guard.getDefaultName()
    ): PermissionAlreadyExists {
        return new PermissionAlreadyExists(
            `A \`${permissionName}\` permission already exists for guard \`${guardName}\`.`
        );
    }
}

export default PermissionAlreadyExists;

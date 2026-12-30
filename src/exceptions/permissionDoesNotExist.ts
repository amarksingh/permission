import BasePermissionDoesNotExist from '@ostro/contracts/permission/permissionDoesNotExist';
import Guard from '../guard';

/**
 * Exception thrown when a requested permission cannot be found.
 */
class PermissionDoesNotExist extends BasePermissionDoesNotExist {
    constructor(message: string) {
        super(message);
        this.name = 'PermissionDoesNotExist';
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static create(
        permissionName: string,
        guardName: string = Guard.getDefaultName()
    ): PermissionDoesNotExist {
        return new PermissionDoesNotExist(
            `There is no permission named \`${permissionName}\` for guard \`${guardName}\`.`
        );
    }

    public static withId(
        permissionId: number | string,
        guardName: string = Guard.getDefaultName()
    ): PermissionDoesNotExist {
        return new PermissionDoesNotExist(
            `There is no permission with id \`${permissionId}\` for guard \`${guardName}\`.`
        );
    }
}

export default PermissionDoesNotExist;

import BaseRoleDoesNotExist from '@ostro/contracts/permission/roleDoesNotExist';
import Guard from '../guard';

/**
 * Exception thrown when a requested role cannot be found.
 */
class RoleDoesNotExist extends BaseRoleDoesNotExist {
    constructor(message: string) {
        super(message);
        this.name = 'RoleDoesNotExist';
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static named(roleName: string, guardName: string = Guard.getDefaultName()): RoleDoesNotExist {
        return new RoleDoesNotExist(`There is no role named \`${roleName}\` for guard \`${guardName}\`.`);
    }

    public static withId(roleId: number | string, guardName: string = Guard.getDefaultName()): RoleDoesNotExist {
        return new RoleDoesNotExist(`There is no role with id \`${roleId}\` for guard \`${guardName}\`.`);
    }
}

export default RoleDoesNotExist;

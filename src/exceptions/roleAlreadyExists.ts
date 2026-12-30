import BaseRoleAlreadyExists from '@ostro/contracts/permission/roleAlreadyExists';
import Guard from '../guard';

/**
 * Exception thrown when attempting to create a duplicate role for the same guard.
 */
class RoleAlreadyExists extends BaseRoleAlreadyExists {
    constructor(message: string) {
        super(message);
        this.name = 'RoleAlreadyExists';
        Object.setPrototypeOf(this, new.target.prototype);
    }

    public static create(roleName: string, guardName: string = Guard.getDefaultName()): RoleAlreadyExists {
        return new RoleAlreadyExists(`A role \`${roleName}\` already exists for guard \`${guardName}\`.`);
    }
}

export default RoleAlreadyExists;

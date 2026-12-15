package gatekeeper

import "fmt"

// ValidateEdge reports whether parent may contain child, as ErrInvalid if
// not. A permission cannot contain a role, and an approval-protected
// permission must stay a leaf: otherwise holding it would grant its children
// without approval.
//
// Store.AddChild calls it on items read in the transaction that inserts the
// edge, so a concurrent UpdateItem cannot invalidate the answer.
func ValidateEdge(parent, child Item) error {
	if parent.Type == PermissionType && child.Type == RoleType {
		return fmt.Errorf("%w: permission %q cannot contain role %q", ErrInvalid, parent.Name, child.Name)
	}
	if parent.Approval != nil {
		return fmt.Errorf("%w: %q requires approval and must stay a leaf", ErrInvalid, parent.Name)
	}
	return nil
}

// ValidateItemUpdate reports whether before may be replaced by after, as
// ErrInvalid if not. The type is fixed at creation, and an item with
// children cannot require approval.
//
// Store.UpdateItem calls it with state read in the transaction that writes
// the item, so a concurrent AddChild cannot invalidate the answer.
func ValidateItemUpdate(before, after Item, hasChildren bool) error {
	if before.Type != after.Type {
		return fmt.Errorf("%w: cannot change %q from %s to %s", ErrInvalid, after.Name, before.Type, after.Type)
	}
	if after.Approval != nil && hasChildren {
		return fmt.Errorf("%w: %q has children; an approval-protected permission must be a leaf", ErrInvalid, after.Name)
	}
	return nil
}

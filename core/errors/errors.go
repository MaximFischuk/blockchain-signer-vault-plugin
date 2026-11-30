package errors

import "fmt"

const (
	MissingFieldFormat = "missing required field: %s"
	MissingFieldCode   = 1001
	InvalidInputCode   = 1002

	StorageErrorCode         = 2001
	StorageEntryNotFoundCode = 2002

	AlreadyExistsFormat = "key with id %q already exists"
	AlreadyExistsCode   = 3001
)

type Error struct {
	Message string
	Code    uint64
}

func (e *Error) GetCode() uint64 {
	return e.Code
}

func (e *Error) Error() string {
	return e.Message
}

func MissingFieldError(fieldName string) *Error {
	return &Error{fmt.Sprintf(MissingFieldFormat, fieldName), MissingFieldCode}
}

func InvalidInputError(message string) *Error {
	return &Error{message, InvalidInputCode}
}

func StorageError(message string) *Error {
	return &Error{message, StorageErrorCode}
}

func EntryNotFoundError(message string) *Error {
	return &Error{message, StorageEntryNotFoundCode}
}

func AlreadyExistsError(id string) *Error {
	return &Error{fmt.Sprintf(AlreadyExistsFormat, id), AlreadyExistsCode}
}

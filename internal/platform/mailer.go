package platform

import (
	"context"
	"log/slog"
)

// Mailer define la interfaz de correo transaccional del servicio.
// Los servicios dependen de esta interfaz, no de una implementación concreta.
type Mailer interface {
	// SendTempPassword envía la contraseña temporal al nuevo usuario.
	SendTempPassword(ctx context.Context, to, name, tempPassword string) error

	// SendPasswordResetLink envía el enlace de recuperación de contraseña.
	SendPasswordResetLink(ctx context.Context, to, name, resetLink string) error

	// SendPasswordChangedAlert notifica que la contraseña fue cambiada.
	SendPasswordChangedAlert(ctx context.Context, to, name string) error

	// SendAccountLockedAlert notifica que la cuenta fue bloqueada.
	SendAccountLockedAlert(ctx context.Context, to, name string) error
}

// NoopMailer es una implementación de Mailer que solo loguea los envíos.
// Se usa en desarrollo hasta tener el proveedor de correo configurado.
type NoopMailer struct{}

// NewNoopMailer crea un mailer no-op.
func NewNoopMailer() *NoopMailer {
	return &NoopMailer{}
}

func (m *NoopMailer) SendTempPassword(_ context.Context, to, name, tempPassword string) error {
	slog.Info("[noop-mailer] contraseña temporal",
		"to", to, "name", name, "temp_password", tempPassword)
	return nil
}

func (m *NoopMailer) SendPasswordResetLink(_ context.Context, to, name, resetLink string) error {
	slog.Info("[noop-mailer] link de recovery",
		"to", to, "name", name, "reset_link", resetLink)
	return nil
}

func (m *NoopMailer) SendPasswordChangedAlert(_ context.Context, to, name string) error {
	slog.Info("[noop-mailer] alerta cambio de contraseña",
		"to", to, "name", name)
	return nil
}

func (m *NoopMailer) SendAccountLockedAlert(_ context.Context, to, name string) error {
	slog.Info("[noop-mailer] alerta cuenta bloqueada",
		"to", to, "name", name)
	return nil
}

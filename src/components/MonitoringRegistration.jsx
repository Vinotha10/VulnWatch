import { useState } from 'react'
import { Mail, RefreshCw } from 'lucide-react'
import api from '../api/vulnApi'

export default function MonitoringRegistration({ onRegistered }) {
  const [email, setEmail] = useState('')
  const [registering, setRegistering] = useState(false)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const registerForMonitoring = async (event) => {
    event.preventDefault()

    const normalizedEmail = email.trim()
    if (!normalizedEmail) {
      setError('Please enter an email address.')
      return
    }

    try {
      setError('')
      setSuccess('')
      await onRegistered?.()
      setRegistering(true)

      const response = await api.post('/github-app/monitoring/register', {
        email: normalizedEmail,
      })

      setSuccess(
        response.data?.message ||
        `Monitoring registration saved for ${normalizedEmail}.`
      )
    } catch (err) {
      setError(
        err.response?.data?.message ||
        err.response?.data?.error ||
        err.message ||
        'Unable to register for monitoring.'
      )
    } finally {
      setRegistering(false)
    }
  }

  return (
    <section className="panel monitoring-registration-panel">
      <div className="scanner-title">
        <Mail size={20} />
        <h3>Register for Monitoring</h3>
      </div>

      <p className="scanner-muted">
        Enter the email address that should receive repository scan reports
        and future vulnerability alerts.
      </p>

      <form onSubmit={registerForMonitoring}>
        <label className="scanner-label" htmlFor="monitoring-alert-email">
          Alert email address
        </label>

        <div className="scanner-repository-input">
          <input
            id="monitoring-alert-email"
            className="scanner-input"
            type="email"
            name="email"
            autoComplete="email"
            placeholder="you@example.com"
            value={email}
            onChange={(event) => {
              setEmail(event.target.value)
              setError('')
              setSuccess('')
            }}
            required
          />

          <button
            className="primary-button"
            type="submit"
            disabled={registering || !email.trim()}
          >
            {registering ? (
              <>
                <RefreshCw size={15} className="spin" />
                Registering...
              </>
            ) : (
              'Register for Monitoring'
            )}
          </button>
        </div>
      </form>

      {error && (
        <div className="error-banner" role="alert">
          <span>{error}</span>
        </div>
      )}

      {success && (
        <p className="scanner-muted" role="status">
          {success}
        </p>
      )}
    </section>
  )
}

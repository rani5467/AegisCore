import React, { useState } from 'react';

export default function LoginScreen({ onLogin, onSkip }) {
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('admin123');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      const ok = await onLogin(username, password);
      if (!ok) setError('Identifiants incorrects');
    } catch (err) {
      setError(err.message || 'Erreur de connexion');
    }
    setBusy(false);
  };

  return (
    <div style={{
      position: 'fixed', inset: 0, zIndex: 9999,
      background: 'rgba(7,14,28,0.95)',
      display: 'flex', alignItems: 'center', justifyContent: 'center',
    }}>
      <form onSubmit={handleSubmit} style={{
        background: '#0d1a2d', border: '1px solid #1a2d45',
        padding: '40px', width: '380px',
        display: 'flex', flexDirection: 'column', gap: '16px',
      }}>
        <div style={{ textAlign: 'center', marginBottom: '10px' }}>
          <div style={{ fontSize: '28px', fontWeight: 900, color: 'var(--cyan,#00f0c8)' }}>
            <span style={{ color: '#ff2255' }}>CYBER</span>AI
          </div>
          <div style={{ fontSize: '11px', color: '#5a7a9a', letterSpacing: '2px' }}>AUTHENTIFICATION SOC</div>
        </div>

        <input
          value={username} onChange={e => setUsername(e.target.value)}
          placeholder="Nom d'utilisateur"
          style={{ padding: '10px', background: '#111', color: '#fff', border: '1px solid #333', fontSize: '14px' }}
        />
        <input
          type="password" value={password} onChange={e => setPassword(e.target.value)}
          placeholder="Mot de passe"
          style={{ padding: '10px', background: '#111', color: '#fff', border: '1px solid #333', fontSize: '14px' }}
        />

        {error && <div style={{ color: '#ff2255', fontSize: '12px', textAlign: 'center' }}>{error}</div>}

        <button type="submit" disabled={busy} style={{
          padding: '12px', background: busy ? '#333' : '#00f0c8', color: '#000',
          border: 'none', fontWeight: 'bold', fontSize: '14px', cursor: 'pointer',
        }}>
          {busy ? '⏳ CONNEXION...' : '🔐 SE CONNECTER'}
        </button>

        <button type="button" onClick={onSkip} style={{
          padding: '8px', background: 'transparent', color: '#5a7a9a',
          border: '1px solid #1a2d45', fontSize: '12px', cursor: 'pointer',
        }}>
          Continuer sans connexion
        </button>
      </form>
    </div>
  );
}

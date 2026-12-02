import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield, Mail, KeyRound, Lock, AlertCircle, CheckCircle2, Loader2, ArrowLeft } from 'lucide-react';
import { apiRequest } from '../services/api';

export function ForgotPassword() {
  const navigate = useNavigate();
  const [step, setStep] = useState(1);
  const [email, setEmail] = useState('');
  const [resetCode, setResetCode] = useState('');
  const [devCodeNotice, setDevCodeNotice] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleRequestCode = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    if (!email.trim()) {
      setError('Please enter your registered email address.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await apiRequest('/auth/forgot-password', {
        method: 'POST',
        body: { email: email.trim() },
      });
      setSuccess(data.message);
      if (data.dev_reset_code) {
        setDevCodeNotice(`Local dev verification code: ${data.dev_reset_code} (expires in ${data.expires_in_minutes} min)`);
      }
      setStep(2);
    } catch (err) {
      setError(err.message || 'Could not process password reset request.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetPassword = async (e) => {
    e.preventDefault();
    setError('');
    setSuccess('');
    if (!resetCode.trim() || !newPassword) {
      setError('Please enter the verification code and a new password.');
      return;
    }

    setSubmitting(true);
    try {
      const data = await apiRequest('/auth/reset-password', {
        method: 'POST',
        body: {
          email: email.trim(),
          reset_code: resetCode.trim(),
          new_password: newPassword,
        },
      });
      setSuccess(data.message);
      setTimeout(() => navigate('/login'), 1500);
    } catch (err) {
      setError(err.message || 'Password reset failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-[#0B1120] flex flex-col justify-center items-center px-4 py-12">
      <div className="w-full max-w-md">
        <div className="flex items-center justify-center gap-3 mb-8">
          <div className="w-11 h-11 rounded-xl bg-[#2563EB]/20 border border-[#2563EB]/40 flex items-center justify-center text-[#38BDF8]">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-2xl font-bold text-white tracking-tight">CyberShield</h1>
            <p className="text-xs text-[#38BDF8] font-medium tracking-wider uppercase">
              Account Recovery
            </p>
          </div>
        </div>

        <div className="bg-[#111827] border border-[#1E293B] rounded-2xl p-6 sm:p-8 shadow-2xl">
          <Link
            to="/login"
            className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-white mb-5"
          >
            <ArrowLeft className="w-3.5 h-3.5" />
            Back to Sign In
          </Link>

          <h2 className="text-xl font-semibold text-white mb-1">Reset your password</h2>
          <p className="text-sm text-slate-400 mb-6">
            {step === 1
              ? 'Enter your email address to generate a 6-digit password reset verification code.'
              : 'Enter the verification code and choose a strong new password.'}
          </p>

          {error && (
            <div className="mb-4 p-3.5 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/30 flex items-start gap-2.5 text-sm text-[#FCA5A5]">
              <AlertCircle className="w-4 h-4 text-[#EF4444] shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          {success && (
            <div className="mb-4 p-3.5 rounded-lg bg-[#22C55E]/10 border border-[#22C55E]/30 flex items-start gap-2.5 text-sm text-[#86EFAC]">
              <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0 mt-0.5" />
              <div>
                <p>{success}</p>
                {devCodeNotice && <p className="mt-1 font-mono text-xs text-[#38BDF8]">{devCodeNotice}</p>}
              </div>
            </div>
          )}

          {step === 1 ? (
            <form onSubmit={handleRequestCode} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Email Address</label>
                <div className="relative">
                  <Mail className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="analyst@organization.com"
                    className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 px-4 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2"
              >
                {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
                Send Verification Code
              </button>
            </form>
          ) : (
            <form onSubmit={handleResetPassword} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Verification Code
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="text"
                    value={resetCode}
                    onChange={(e) => setResetCode(e.target.value)}
                    placeholder="6-digit code"
                    className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm font-mono text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  New Password
                </label>
                <div className="relative">
                  <Lock className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                  <input
                    type="password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Min 8 chars, upper, lower, number"
                    className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-[#0B1120] border border-[#1E293B] text-sm text-white placeholder-slate-500 focus:outline-none focus:border-[#2563EB]"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 px-4 rounded-lg bg-[#2563EB] hover:bg-blue-500 disabled:opacity-60 text-white text-sm font-medium flex items-center justify-center gap-2"
              >
                {submitting ? <Loader2 className="w-4 h-4 animate-spin" /> : null}
                Update Password
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

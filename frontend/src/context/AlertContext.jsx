import React, { createContext, useContext, useEffect, useRef, useState, useCallback } from 'react';
import { apiRequest } from '../services/api';
import { useAuth } from './AuthContext';

const AlertContext = createContext(null);

export function AlertProvider({ children }) {
  const { isAuthenticated, settings } = useAuth();
  const [unreadCount, setUnreadCount] = useState(0);
  const [latestAlerts, setLatestAlerts] = useState([]);
  const [lastUpdated, setLastUpdated] = useState(null);
  const seenAlertIdsRef = useRef(new Set());
  const initializedRef = useRef(false);

  const pollAlerts = useCallback(async () => {
    if (!isAuthenticated) {
      setUnreadCount(0);
      setLatestAlerts([]);
      return;
    }
    try {
      const data = await apiRequest('/alerts/poll');
      setUnreadCount(data.unread_count || 0);
      const alerts = data.latest_alerts || [];
      setLatestAlerts(alerts);
      setLastUpdated(new Date());

      if (!initializedRef.current) {
        alerts.forEach((a) => seenAlertIdsRef.current.add(a.id));
        initializedRef.current = true;
      } else {
        const newAlerts = alerts.filter((a) => !seenAlertIdsRef.current.has(a.id) && !a.is_read);
        newAlerts.forEach((a) => seenAlertIdsRef.current.add(a.id));

        if (
          newAlerts.length > 0 &&
          settings?.browser_notifications &&
          typeof window !== 'undefined' &&
          'Notification' in window &&
          window.Notification.permission === 'granted'
        ) {
          const top = newAlerts[0];
          new window.Notification(`CyberShield ${top.risk_level} Alert`, {
            body: `${top.threat_name} — ${top.related_target}`,
          });
        }
      }
    } catch {
      // Silent retry on next poll tick
    }
  }, [isAuthenticated, settings?.browser_notifications]);

  useEffect(() => {
    if (!isAuthenticated) {
      initializedRef.current = false;
      seenAlertIdsRef.current.clear();
      return;
    }
    pollAlerts();
    const intervalSec = Math.max(5, settings?.auto_poll_interval_sec || 15);
    const id = setInterval(pollAlerts, intervalSec * 1000);
    return () => clearInterval(id);
  }, [isAuthenticated, settings?.auto_poll_interval_sec, pollAlerts]);

  return (
    <AlertContext.Provider value={{ unreadCount, latestAlerts, lastUpdated, pollAlerts }}>
      {children}
    </AlertContext.Provider>
  );
}

export function useAlerts() {
  const ctx = useContext(AlertContext);
  if (!ctx) {
    throw new Error('useAlerts must be used inside AlertProvider');
  }
  return ctx;
}

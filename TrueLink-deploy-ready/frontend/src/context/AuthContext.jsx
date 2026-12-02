import { createContext, useContext, useEffect, useState } from "react";
import { api } from "@/lib/api";

const AuthCtx = createContext(null);

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!localStorage.getItem("tl_token")) return setLoading(false);
    api.get("/auth/me").then((r) => setUser(r.data)).catch(() => localStorage.removeItem("tl_token")).finally(() => setLoading(false));
  }, []);

  const authenticate = async (mode, body) => {
    const { data } = await api.post(`/auth/${mode}`, body);
    localStorage.setItem("tl_token", data.token);
    setUser(data.user);
  };
  const logout = () => {
    localStorage.removeItem("tl_token");
    setUser(null);
  };
  return <AuthCtx.Provider value={{ user, loading, authenticate, logout }}>{children}</AuthCtx.Provider>;
};

export const useAuth = () => useContext(AuthCtx);

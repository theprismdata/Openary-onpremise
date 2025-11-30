// theprismdata@gmail.com
import React, { createContext, useContext, useState } from 'react';

const UploadContext = createContext();

export const useUpload = () => {
  const context = useContext(UploadContext);
  if (!context) {
    throw new Error('useUpload must be used within UploadProvider');
  }
  return context;
};

export const UploadProvider = ({ children }) => {
  const [showUploadModal, setShowUploadModal] = useState(false);

  const openUploadModal = () => setShowUploadModal(true);
  const closeUploadModal = () => setShowUploadModal(false);

  return (
    <UploadContext.Provider
      value={{
        showUploadModal,
        setShowUploadModal,
        openUploadModal,
        closeUploadModal,
      }}
    >
      {children}
    </UploadContext.Provider>
  );
};


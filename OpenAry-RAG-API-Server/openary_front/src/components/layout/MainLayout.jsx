// theprismdata@gmail.com
import React from "react";
import { useSelector } from "react-redux";
import { useUpload } from "../../contexts/UploadContext";

export default function MainLayout({ children }) {
  const { isAuthenticated } = useSelector((state) => state.auth);
  const { openUploadModal } = useUpload();

  if (!isAuthenticated) {
    return children;
  }

  return (
    <div className="flex flex-col h-screen">
      {/* Header */}
      <header className="bg-white border-b border-gray-200 px-4 py-3 flex-shrink-0">
        <div className="flex items-center justify-between">
          <div className="flex items-center">
            <div className="w-10 h-10 rounded-full bg-[#f8e8d8] flex items-center justify-center mr-3">
              <img
                src="/images/coding-sloth.png"
                alt="OpenAry Logo"
                className="w-8 h-8 object-contain"
              />
            </div>
            <h1 className="text-xl font-bold text-gray-800">OpenAry</h1>
          </div>
          
          {/* 문서 등록 버튼 */}
          {isAuthenticated && (
            <button
              onClick={openUploadModal}
              className="flex items-center space-x-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors duration-200 shadow-md"
              title="문서 등록"
            >
              <svg className="w-5 h-5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M7 16a4 4 0 01-.88-7.903A5 5 0 1115.9 6L16 6a5 5 0 011 9.9M15 13l-3-3m0 0l-3 3m3-3v12" />
              </svg>
              <span className="font-medium">문서 등록</span>
            </button>
          )}
        </div>
      </header>

      {/* Main Content Area */}
      <div className="flex-1 overflow-hidden">
        {children}
      </div>
    </div>
  );
}
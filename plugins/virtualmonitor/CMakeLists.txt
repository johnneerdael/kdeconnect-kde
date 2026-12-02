kdeconnect_add_plugin(kdeconnect_virtualmonitor SOURCES
    virtualmonitorplugin.cpp
    virtualmonitorhelpers.cpp
    virtualmonitorwin32.cpp
)
target_link_libraries(kdeconnect_virtualmonitor
    kdeconnectcore
    Qt::Core
    Qt::Multimedia
    Qt::DBus
    KF6::I18n
)
if (WIN32)
    target_link_libraries(kdeconnect_virtualmonitor Advapi32)
endif()

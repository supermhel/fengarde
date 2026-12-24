- `ruggedcom_ros` reads two RUGGEDCOM ROS 802.1X port-security messages (port authorized, authentication failed) as
  Authentication (3002/1 and 3002/4); the client MAC is `src_endpoint.mac`. `ot_netdevice_failed_logon_burst` leaves
  the failures out. Account lockout and configuration changes stay unmapped: no activity in the class table fits.
  Synthetic lines written from the ROS v5.5 manual only, no device capture.

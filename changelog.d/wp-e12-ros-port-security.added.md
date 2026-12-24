- `ruggedcom_ros` reads two RUGGEDCOM ROS 802.1X port-security messages (port authorized, authentication failed) as
  Authentication (3002/1 and 3002/4); the client MAC is `src_endpoint.mac`. `ot_netdevice_failed_logon_burst` leaves
  the failures out. Both Siemens parsers
  read an account or service lockout as Authentication (3002) activity Other, named `Lockout`, and a changed device
  configuration as a new class in the table, Device Config State Change (5019), with the switch in `device`.
  Synthetic lines written from the Siemens documents only, no device capture.

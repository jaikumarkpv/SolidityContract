async function main() {
  const Contract = await ethers.getContractFactory("CertificateRegistry");
  const contract = await Contract.deploy();
  await contract.waitForDeployment();
  console.log("Deployed at:", await contract.getAddress());
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});

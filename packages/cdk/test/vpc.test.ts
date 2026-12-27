import { expect, test } from 'bun:test';
import { synthesize } from './helpers';

/* eslint-disable @typescript-eslint/no-explicit-any */

const { vpc } = synthesize();

function gatewayEndpoint(service: string): any {
  return Object.values(vpc.findResources('AWS::EC2::VPCEndpoint')).find(
    (e: any) =>
      e.Properties.VpcEndpointType === 'Gateway' &&
      JSON.stringify(e.Properties.ServiceName).includes(service)
  );
}

test('tasks can reach S3, whose gateway endpoint has public addresses and no security group', () => {
  const groups = Object.values(vpc.findResources('AWS::EC2::SecurityGroup'));
  const tasks: any = groups.find((g: any) => /Fargate/.test(g.Properties.GroupDescription));
  expect(tasks.Properties.SecurityGroupEgress).toContainEqual(
    expect.objectContaining({ CidrIp: '0.0.0.0/0', IpProtocol: 'tcp', FromPort: 443, ToPort: 443 })
  );
});

test('the VPC has no route to the internet', () => {
  vpc.resourceCountIs('AWS::EC2::InternetGateway', 0);
  vpc.resourceCountIs('AWS::EC2::NatGateway', 0);
});

test.each(['s3', 'dynamodb'])('the %s endpoint only reaches resources in this account', (service) => {
  const statements: any[] = gatewayEndpoint(service).Properties.PolicyDocument?.Statement ?? [];
  expect(statements.length).toBeGreaterThan(0);

  const open = statements.filter((s) => !s.Condition?.StringEquals?.['aws:ResourceAccount']);
  if (service === 's3') {
    // ECR serves image layers from this AWS-owned bucket
    expect(open).toHaveLength(1);
    expect(open[0].Action).toBe('s3:GetObject');
    expect(JSON.stringify(open[0].Resource)).toContain('starport-layer-bucket/*');
  } else {
    expect(open).toHaveLength(0);
  }
});

/** The names of the interface endpoints' services, such as `ecr.api`, with their properties */
const interfaceEndpoints = Object.values(vpc.findResources('AWS::EC2::VPCEndpoint'))
  .filter((e: any) => e.Properties.VpcEndpointType === 'Interface')
  .map((e: any): [string, any] => [e.Properties.ServiceName.replace('com.amazonaws.us-east-1.', ''), e.Properties]);

// AWS does not document endpoint policies for EventBridge
test.each(interfaceEndpoints.filter(([service]) => service !== 'events'))(
  'the %s endpoint only accepts credentials of this account',
  (_, { PolicyDocument }) => {
    expect(PolicyDocument?.Statement).toEqual([
      expect.objectContaining({
        Effect: 'Allow',
        Principal: { AWS: '*' },
        Condition: { StringEquals: { 'aws:PrincipalAccount': '111111111111' } },
      }),
    ]);
  }
);

test('only the forensic tasks can connect to the interface endpoints', () => {
  const groupId = (description: RegExp) =>
    Object.entries(vpc.findResources('AWS::EC2::SecurityGroup')).find(([, g]: any) =>
      description.test(g.Properties.GroupDescription)
    )![0];
  const endpoints = groupId(/VPC endpoints/);
  const { SecurityGroupIngress } = vpc.findResources('AWS::EC2::SecurityGroup')[endpoints].Properties;
  expect(SecurityGroupIngress ?? []).toEqual([]);

  const rules: any[] = Object.values(vpc.findResources('AWS::EC2::SecurityGroupIngress'));
  expect(rules.map((r) => r.Properties)).toEqual([
    expect.objectContaining({
      GroupId: { 'Fn::GetAtt': [endpoints, 'GroupId'] },
      SourceSecurityGroupId: { 'Fn::GetAtt': [groupId(/Fargate/), 'GroupId'] },
      FromPort: 443,
      ToPort: 443,
    }),
  ]);
});

test('there are no endpoints for services that nothing uses', () => {
  const services = interfaceEndpoints.map(([service]) => service);
  expect(services).not.toContain('secretsmanager');
  expect(services).not.toContain('states');
});
